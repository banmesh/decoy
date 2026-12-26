// decoy: a config-driven HTTP honeypot-web responder that runs behind nginx.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html/template"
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
)

type Route struct {
	Method  string            `json:"method"` // empty = any
	Path    string            `json:"path"`   // regex, matched against the whole path
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	File    string            `json:"file"` // template in templates/
	Body    string            `json:"body"` // inline body, used if file is empty
	Vars    map[string]any    `json:"vars"` // values for the template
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
}

var (
	current atomic.Pointer[State]
	events  = log.New(os.Stdout, "", 0)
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

func (st *State) pick(host string) *Skin {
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
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if i, err := d.Info(); err == nil {
			fmt.Fprint(h, p, i.Size(), i.ModTime().UnixNano())
		}
		return nil
	})
	return h.Sum64()
}

func watch(dir string, last uint64) {
	for range time.Tick(2 * time.Second) {
		now := stamp(dir)
		if now == last {
			continue
		}
		last = now
		st, err := load(dir)
		if err != nil {
			log.Printf("reload failed, keeping old config: %v", err)
			continue
		}
		current.Store(st)
		log.Print("config reloaded")
	}
}

func clip(s string) string {
	if len(s) > 512 {
		return s[:512]
	}
	return s
}

func handle(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	st := current.Load()
	s := st.pick(host)

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	_ = r.ParseForm() // a bad body still gets logged and answered
	form := map[string]string{}
	for k, v := range r.PostForm {
		if len(form) < 20 {
			form[clip(k)] = clip(strings.Join(v, ","))
		}
	}
	user, pass, basic := r.BasicAuth()

	status := http.StatusOK
	defer func() {
		ev := map[string]any{
			"time": time.Now().UTC().Format(time.RFC3339), "ip": r.Header.Get("X-Real-IP"),
			"skin": s.name, "host": clip(host), "method": r.Method, "uri": clip(r.RequestURI),
			"status": status, "ua": clip(r.UserAgent()),
		}
		if len(form) > 0 {
			ev["form"] = form
		}
		if basic {
			ev["basic_user"], ev["basic_pass"] = clip(user), clip(pass)
		}
		b, _ := json.Marshal(ev)
		events.Print(string(b))
	}()

	for k, v := range s.Headers {
		w.Header().Set(k, v)
	}

	// route order: this skin, then _common; static files; then the default
	owner, route := s, find(s, r)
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
				http.ServeFileFS(w, r, fsys, name)
				return
			}
		}
		owner, route = st.common, &st.common.Default
	}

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
	w.Write(body)
}

func main() {
	dir := "skins"
	if v := os.Getenv("SKINS_DIR"); v != "" {
		dir = v
	}
	first := stamp(dir)
	st, err := load(dir)
	if err != nil {
		log.Fatal(err)
	}
	current.Store(st)
	go watch(dir, first)
	srv := &http.Server{
		Addr: ":8080", Handler: http.HandlerFunc(handle),
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
