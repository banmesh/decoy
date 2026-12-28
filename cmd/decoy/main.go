// decoy: a config-driven HTTP honeypot responder that runs behind nginx.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"decoy/internal/config"
	logger "decoy/internal/log"
	"decoy/internal/util"
)

type Route struct {
	Method  string            `json:"method"` // empty = any
	Path    string            `json:"path"`   // regex, matched against the whole path
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	File    string            `json:"file"` // template in templates/
	Body    string            `json:"body"` // inline body, used if file is empty
	Vars    map[string]any    `json:"vars"` // values for the template
	NoLog   bool              `json:"nolog,omitempty"`
	re      *regexp.Regexp
}

type Skin struct {
	Hosts   []string          `json:"hosts"` // regexes matched against the hostname
	Headers map[string]string `json:"headers"`
	Routes  []*Route          `json:"routes"`
	Default Route             `json:"default"`
	name    string
	tmpl    map[string]*template.Template
	static  fs.FS
	hostRe  []*regexp.Regexp
}

// The "_common" skin serves every host; other skins override it.
const common = "_common"

type State struct {
	skins  []*Skin // in directory name order; first host match wins
	common *Skin
	known  map[string]*Skin // names from NAMES_FILE; nil skin = none assigned
}

var (
	current atomic.Pointer[State]
	events  = log.New(os.Stdout, "", 0)
	reqLog  *logger.Logger // set in main() when logging is enabled
	cfg     *config.Config
)

// load reads every skin. Any error rejects the whole set.
func load(dir string) (*State, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	st := &State{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		base := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(filepath.Join(base, "config.json"))
		if err != nil {
			return nil, err
		}
		s := &Skin{name: e.Name(), tmpl: map[string]*template.Template{}, static: os.DirFS(filepath.Join(base, "files"))}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(s); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		all := append([]*Route{&s.Default}, s.Routes...)
		for _, r := range all {
			if r.re, err = regexp.Compile("^(?:" + r.Path + ")$"); err != nil {
				return nil, fmt.Errorf("%s: %w", e.Name(), err)
			}
			if r.Status != 0 && (r.Status < 100 || r.Status > 999) {
				return nil, fmt.Errorf("%s: bad status %d", e.Name(), r.Status)
			}
			if r.File != "" && s.tmpl[r.File] == nil {
				p := filepath.Join(base, "templates", filepath.Base(r.File))
				if _, err := os.Stat(p); err != nil {
					p = filepath.Join(dir, common, "templates", filepath.Base(r.File))
				}
				t, err := template.ParseFiles(p)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", e.Name(), err)
				}
				s.tmpl[r.File] = t
			}
		}
		for _, h := range s.Hosts {
			re, err := regexp.Compile("(?i)" + h)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", e.Name(), err)
			}
			s.hostRe = append(s.hostRe, re)
		}
		if s.name == common {
			st.common = s
		} else {
			st.skins = append(st.skins, s)
		}
	}
	if st.common == nil {
		return nil, fmt.Errorf("%s/%s is missing", dir, common)
	}
	return st, nil
}

// addNames assigns a skin to every listed name. Names that match no skin get
// the one chosen by unmatched: "" (fallback), "rotate" or a skin name.
func (st *State) addNames(file, unmatched string) error {
	st.known = map[string]*Skin{}
	var forced *Skin
	for _, s := range st.skins {
		if s.name == unmatched {
			forced = s
		}
	}
	if unmatched != "" && unmatched != "rotate" && forced == nil {
		return fmt.Errorf("UNMATCHED: no skin called %q", unmatched)
	}
	if file == "" {
		return nil
	}
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // sync has not run yet
	} else if err != nil {
		return err
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, n := range names {
		n = strings.ToLower(n)
		s := st.pick(n)
		label := s.name
		if s == st.common {
			switch {
			case forced != nil:
				st.known[n], label = forced, forced.name
			case unmatched == "rotate" && len(st.skins) > 0:
				h := fnv.New32a()
				h.Write([]byte(n))
				pick := st.skins[h.Sum32()%uint32(len(st.skins))]
				st.known[n], label = pick, pick.name
			default:
				st.known[n], label = nil, "(fallback)"
			}
		} else {
			st.known[n] = s
		}
		log.Printf("name %s -> %s", n, label)
	}
	return nil
}

func (st *State) pick(host string) *Skin {
	if s := st.known[host]; s != nil {
		return s
	}
	for _, s := range st.skins {
		for _, re := range s.hostRe {
			if re.MatchString(host) {
				return s
			}
		}
	}
	return st.common
}

func find(s *Skin, r *http.Request) *Route {
	for _, c := range s.Routes {
		if (c.Method == "" || c.Method == r.Method) && c.re.MatchString(r.URL.Path) {
			return c
		}
	}
	return nil
}

// stamp changes whenever a file is added, removed or modified.
func stamp(dir string) uint64 {
	h := fnv.New64a()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		i, err := d.Info()
		if err != nil {
			return err
		}
		if _, err := fmt.Fprint(h, p, i.Size(), i.ModTime().UnixNano()); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		log.Printf("stamp %s: %v", dir, err)
	}
	return h.Sum64()
}

// loadAll reads the skins and then the optional name list.
func loadAll(dir string) (*State, error) {
	st, err := load(dir)
	if err != nil {
		return nil, err
	}
	return st, st.addNames(os.Getenv("NAMES_FILE"), os.Getenv("UNMATCHED"))
}

func stampAll(dir string) uint64 {
	h := stamp(dir)
	if f := os.Getenv("NAMES_FILE"); f != "" {
		h ^= stamp(f) * 31
	}
	return h
}

func watch(dir string, last uint64) {
	for range time.Tick(2 * time.Second) {
		now := stampAll(dir)
		if now == last {
			continue
		}
		last = now
		st, err := loadAll(dir)
		if err != nil {
			log.Printf("reload failed, keeping old config: %v", err)
			continue
		}
		current.Store(st)
		log.Print("config reloaded")
	}
}

func handle(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	st := current.Load()
	s, listed, source := st.pickRequest(host, r)

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)

	// Capture raw body (bounded) before ParseForm consumes it.
	var rawBody []byte
	if cfg != nil && cfg.LogBodyBytes > 0 {
		rawBody, _ = io.ReadAll(io.LimitReader(r.Body, int64(cfg.LogBodyBytes)))
		// Put the captured prefix back in front of the unread rest, so
		// ParseForm still sees the whole body.
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(rawBody), r.Body))
	}

	_ = r.ParseForm() // a bad body still gets logged and answered
	form := map[string]string{}
	for k, v := range r.PostForm {
		if len(form) < 20 {
			form[util.Clip(k)] = util.Clip(strings.Join(v, ","))
		}
	}
	user, pass, basic := r.BasicAuth()

	status := http.StatusOK
	skipLog := false

	defer func() {
		if skipLog {
			return
		}
		ev := map[string]any{
			"time": time.Now().UTC().Format(time.RFC3339), "ip": r.Header.Get("X-Real-IP"),
			"skin": s.name, "host": util.Clip(host), "method": r.Method, "uri": util.Clip(r.RequestURI),
			"status": status, "ua": util.Clip(r.UserAgent()),
			"listed_host": listed, // FIX: was known_host
			"match":       source, // FIX: names / hosts / path / fallback
		}
		if len(form) > 0 {
			ev["form"] = form
		}
		if basic {
			ev["basic_user"], ev["basic_pass"] = util.Clip(user), util.Clip(pass)
		}

		// Body (bounded, already captured above)
		if cfg != nil && cfg.LogBodyBytes > 0 && len(rawBody) > 0 {
			b := rawBody
			if len(b) > cfg.LogBodyBytes {
				b = b[:cfg.LogBodyBytes]
			}
			ev["body"] = util.ClipN(string(b), cfg.LogBodyBytes)
			ev["body_bytes"] = r.ContentLength // declared size; -1 if unknown (chunked)
		}

		// Headers (opt-in). Allowlist non-empty implies headers on.
		if cfg != nil && (cfg.LogHeaders || len(cfg.LogHeaderAllowlist) > 0) {
			if h := logRequestHeaders(r, cfg.LogHeaderAllowlist); len(h) > 0 {
				ev["headers"] = h
			}
		}

		if reqLog != nil {
			reqLog.Event("request", ev)
		} else {
			b, _ := json.Marshal(ev)
			events.Print(string(b))
		}
	}()

	for k, v := range s.Headers {
		w.Header().Set(k, v)
	}

	// route order: this skin, then _common; static files; then the default
	owner, route := s, find(s, r)
	if route == nil {
		// try other skins' routes by path before _common
		if cfg != nil && cfg.PathFallback {
			if ps := st.pickByPath(r); ps != nil && ps != s {
				owner, route = ps, find(ps, r)
			}
		}
	}
	if route == nil {
		owner, route = st.common, find(st.common, r)
	}
	if route == nil {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		for _, fsys := range []fs.FS{s.static, st.common.static} {
			if !fs.ValidPath(name) {
				break
			}
			if i, err := fs.Stat(fsys, name); err == nil && i.Mode().IsRegular() {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				if ext := path.Ext(name); ext == ".css" || ext == ".js" || ext == ".png" || ext == ".svg" || ext == ".ico" {
					w.Header().Del("Content-Type")
				}
				skipLog = true // FIX: don't log static hits
				http.ServeFileFS(w, r, fsys, name)
				return
			}
		}
		owner, route = st.common, &st.common.Default
	}

	skipLog = route.NoLog

	body := []byte(route.Body)
	if t := owner.tmpl[route.File]; t != nil {
		var buf bytes.Buffer
		if err := t.Execute(&buf, map[string]any{"Host": host, "Form": form, "Vars": route.Vars}); err != nil {
			log.Printf("template %s: %v", route.File, err)
		}
		body = buf.Bytes()
	}
	for k, v := range route.Headers {
		w.Header().Set(k, v)
	}
	if route.Status != 0 {
		status = route.Status
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// logRequestHeaders returns the headers to log. If allow is empty, all headers
// are returned; otherwise only the allowlisted ones (matched case-insensitively
// via canonical MIME header keys). Credential headers are always redacted.
func logRequestHeaders(r *http.Request, allow []string) map[string]string {
	h := map[string]string{}
	if len(allow) > 0 {
		for _, name := range allow {
			if vs := r.Header.Values(name); len(vs) > 0 {
				h[http.CanonicalHeaderKey(name)] = util.Clip(strings.Join(vs, ","))
			}
		}
	} else {
		for k, vs := range r.Header {
			h[k] = util.Clip(strings.Join(vs, ","))
		}
	}
	for _, k := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if _, ok := h[k]; ok {
			h[k] = "(redacted)"
		}
	}
	return h
}

// pickByPath returns the first skin whose route matches the request.
func (st *State) pickByPath(r *http.Request) *Skin {
	for _, s := range st.skins {
		if find(s, r) != nil {
			return s
		}
	}
	if find(st.common, r) != nil {
		return st.common
	}
	return nil
}

// pickRequest selects a skin: known host, then hostRe, then path fallback.
// Returns the skin, whether the host was explicitly listed in NAMES_FILE, and
// the source of the match ("names", "hosts", "path", "fallback").
func (st *State) pickRequest(host string, r *http.Request) (*Skin, bool, string) {
	if s, listed := st.known[host]; listed {
		if s != nil {
			return s, true, "names"
		}
		return st.common, true, "fallback"
	}
	for _, s := range st.skins {
		for _, re := range s.hostRe {
			if re.MatchString(host) {
				return s, false, "hosts"
			}
		}
	}
	if cfg != nil && cfg.PathFallback {
		if s := st.pickByPath(r); s != nil {
			return s, false, "path"
		}
	}
	return st.common, false, "fallback"
}

func main() {

	// Subcommands don't need the request logger; dispatch them first.
	if len(os.Args) > 1 && os.Args[1] == "sync" {
		runSync(os.Args[2:])
		return
	}

	loaded, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "decoy: %v\n", err)
		os.Exit(1)
	}

	cfg = loaded

	if cfg.LogEnabled {
		if dir := filepath.Dir(cfg.LogPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "decoy: mkdir log dir: %v\n", err)
				os.Exit(1)
			}
		}
		lg, err := logger.Open(cfg.LogPath, cfg.LogMaxBytes, cfg.LogMaxFiles)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decoy: open log: %v\n", err)
			os.Exit(1)
		}
		reqLog = lg
		defer func() {
			if err := lg.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "decoy: close log: %v\n", err)
			}
		}()
	} else {
		log.Printf("logging disabled")
	}

	dir := "skins"
	if v := os.Getenv("SKINS_DIR"); v != "" {
		dir = v
	}
	first := stampAll(dir)
	st, err := loadAll(dir)
	if err != nil {
		log.Fatal(err)
	}
	current.Store(st)
	go watch(dir, first)
	var handler http.Handler = http.HandlerFunc(handle)
	if cfg.WAF {
		if handler, err = withWAF(handler, cfg.WAFRulesFile); err != nil {
			log.Fatalf("waf: %v", err)
		}
	}

	// Separate listener so /healthz never shadows a path of the app.
	health := &http.Server{Addr: ":8081", ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })}
	go func() { log.Fatal(health.ListenAndServe()) }()

	srv := &http.Server{
		Addr: ":8080", Handler: handler,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
	}
	if _, err := fmt.Fprintf(os.Stdout, "Server started on %s\n", srv.Addr); err != nil {
		log.Printf("write startup message: %v", err)
	}
	log.Fatal(srv.ListenAndServe())
}
