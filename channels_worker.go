package main

import (
	"fmt"
	"io"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
	"gitlab.gutocarvalho.net/open/gcn/goweb/notify"
	"gitlab.gutocarvalho.net/open/gcn/goweb/seal"
)

// The worker's side of notification channels. While no channel exists on the panel, the
// notifiers of config.toml are used as before; once one does, only the panel's channels
// are (the ones enabled and set to receive that kind of message).

// recorder logs every send of a channel in deliveries.
type recorder struct {
	watch.Notifier
	st   *store.Store
	id   int64
	name string
	now  func() time.Time
}

func (r recorder) record(what string, err error) {
	d := store.Delivery{At: r.now().UTC(), ChannelID: r.id, Channel: r.name, What: what, OK: err == nil}
	if err != nil {
		d.Error = err.Error() // notifiers only report scheme://host (watch.Where)
	}
	if e := r.st.RecordDelivery(d); e != nil {
		log.Printf("delivery: %v", e)
	}
}

func (r recorder) Send(f []*watch.Finding) error {
	err := r.Notifier.Send(f)
	ids := make([]string, 0, len(f))
	for i, x := range f {
		if i == 3 {
			ids = append(ids, "…")
			break
		}
		ids = append(ids, x.ID)
	}
	r.record(fmt.Sprintf("%d alert(s) · %s", len(f), strings.Join(ids, ", ")), err)
	return err
}

func (r recorder) SendText(subject, text, key string) error {
	err := r.Notifier.SendText(subject, text, key)
	r.record(subject, err)
	return err
}

// channelNotifiers returns the panel's channels that receive what ("alerts", "summary",
// "failures"). web=false means there is no channel at all: use config.toml.
func (w *worker) channelNotifiers(what string) (ns []watch.Notifier, web bool) {
	chans, err := w.st.Channels()
	if err != nil {
		log.Printf("channels: %v", err)
		return nil, false
	}
	if len(chans) == 0 {
		return nil, false
	}
	for _, c := range chans {
		if !c.Enabled || !c.Gets(what) {
			continue
		}
		n, err := w.buildChannel(c)
		if err != nil {
			log.Printf("channel %q: %v", c.Name, err)
			continue
		}
		ns = append(ns, n)
	}
	return ns, true
}

// buildChannel opens a channel's secrets and makes its notifier (wrapped to log sends).
func (w *worker) buildChannel(c store.Channel) (watch.Notifier, error) {
	kind, ok := notify.KindByName(c.Kind)
	if !ok {
		return nil, fmt.Errorf("unknown kind %q", c.Kind)
	}
	values := map[string]string{}
	for k, v := range c.Settings {
		values[k] = v
	}
	for k, sealed := range c.Sealed {
		if w.key == nil {
			return nil, fmt.Errorf("the worker has no key (CVE_WATCH_WORKER_KEY) to open its secrets")
		}
		// bound to this kind, field and destination: a secret moved elsewhere does not open
		v, err := w.key.OpenBound(sealed, kind.Binding(k, c.Settings))
		if err != nil {
			return nil, fmt.Errorf("%s: %v", k, err)
		}
		values[k] = v
	}
	n, err := watch.NewChannel(kind.Name, values)
	if err != nil {
		return nil, err
	}
	return recorder{Notifier: n, st: w.st, id: c.ID, name: c.Name, now: w.now}, nil
}

// testChannel sends a test message through one channel.
func (w *worker) testChannel(payload, by string, out io.Writer) int {
	id, err := strconv.ParseInt(payload, 10, 64)
	if err != nil {
		fmt.Fprintln(out, "bad channel id")
		return 1
	}
	c, err := w.st.Channel(id)
	if err != nil {
		fmt.Fprintf(out, "channel %d: %v\n", id, err)
		return 1
	}
	n, err := w.buildChannel(c)
	if err != nil {
		fmt.Fprintf(out, "%s: %v\n", c.Name, err)
		return 1
	}
	text := fmt.Sprintf("🔔 cve-watch: test message for channel %q, asked for by %s. Nothing to do.", c.Name, by)
	if err := n.SendText("test", text, fmt.Sprintf("test-%d-%d", id, w.now().Unix())); err != nil {
		fmt.Fprintf(out, "%s: %v\n", c.Name, err)
		return 1
	}
	fmt.Fprintf(out, "%s: test sent\n", c.Name)
	return 0
}

// importChannels turns config.toml's notifiers into channels on the panel, sealing their
// secrets (read from the worker's environment) with the worker's own public key. Only
// when no channel exists yet.
func (w *worker) importChannels(by string, out io.Writer) int {
	if w.key == nil {
		fmt.Fprintln(out, "the worker has no key (CVE_WATCH_WORKER_KEY): secrets cannot be sealed")
		return 1
	}
	chans, err := w.st.Channels()
	if err != nil || len(chans) > 0 {
		fmt.Fprintln(out, "channels exist already: nothing imported")
		return 1
	}
	n := 0
	for _, name := range []string{"mastodon", "mattermost", "email"} {
		t, ok := w.cfg.Notifiers[name]
		if !ok {
			continue
		}
		kind, ok := notify.KindByName(name)
		if !ok {
			continue
		}
		values, err := watch.FromConfig(name, t)
		if err != nil {
			fmt.Fprintf(out, "%s: %v (skipped)\n", name, err)
			continue
		}
		c := store.Channel{Kind: name, Name: importName(kind, values), Enabled: t.Enabled(),
			Settings: map[string]string{}, Sealed: map[string]string{}, Receives: []string{"alerts", "summary"}}
		for _, f := range kind.Fields {
			if v, ok := values[f.Key]; ok && f.Type != notify.FSecret {
				c.Settings[f.Key] = v
			}
		}
		for _, f := range kind.Fields {
			v, ok := values[f.Key]
			if !ok {
				continue
			}
			if f.Type == notify.FSecret {
				if c.Sealed[f.Key], err = seal.SealBound(w.key.PublicHex(), v, kind.Binding(f.Key, c.Settings)); err != nil {
					fmt.Fprintf(out, "%s: %v\n", name, err)
					return 1
				}
			} else {
				c.Settings[f.Key] = v
			}
		}
		if _, errs := kind.Check(c.Settings, sealedKeys(c.Sealed)); len(errs) > 0 {
			fmt.Fprintf(out, "%s: config.toml values do not pass the panel's checks (%v); imported, fix it there\n", name, errs)
		}
		if _, err := w.st.CreateChannel(c, by, w.now().UTC()); err != nil {
			fmt.Fprintf(out, "%s: %v\n", name, err)
			return 1
		}
		n++
		fmt.Fprintf(out, "imported %s as %q\n", name, c.Name)
	}
	if n == 0 {
		fmt.Fprintln(out, "config.toml has no notifier to import")
	}
	return 0
}

func sealedKeys(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func importName(k notify.Kind, v map[string]string) string {
	switch k.Name {
	case "mastodon":
		host := v["instance"]
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
		if v["mention"] != "" {
			return "Mastodon " + v["mention"] + " (" + host + ")"
		}
		return "Mastodon (" + host + ")"
	case "email":
		return "E-mail " + strings.ReplaceAll(v["to"], "\n", ", ")
	}
	return k.Label
}

// failureNotice tells the channels that asked for it that a check failed.
func (w *worker) failureNotice(result string, at time.Time, loc *time.Location) {
	ns, web := w.channelNotifiers("failures")
	if !web || len(ns) == 0 {
		return
	}
	var lines []string
	for _, l := range strings.Split(result, "\n") {
		if strings.Contains(l, "failed") || strings.HasPrefix(l, "web product") || strings.HasPrefix(l, "state:") {
			lines = append(lines, "- "+l)
		}
	}
	if len(lines) == 0 {
		return
	}
	if len(lines) > 8 {
		lines = append(lines[:8], "- …")
	}
	text := fmt.Sprintf("⚠️ cve-watch: the check of %s had problems:\n%s", at.In(loc).Format("2006-01-02 15:04"), strings.Join(lines, "\n"))
	for _, n := range ns {
		if err := n.SendText("check failed", text, fmt.Sprintf("fail-%d", at.Unix())); err != nil {
			log.Printf("failure notice: %v", err)
		}
	}
}

// unavailableNotice tells the channels that a source was down (timeout, 5xx) during a
// check that otherwise went well, so someone looks at it. Without channels on the panel
// it goes through config.toml's notifiers, as the alerts do.
func (w *worker) unavailableNotice(cfg *watch.Config, result string, at time.Time, loc *time.Location) {
	var lines []string
	for _, l := range strings.Split(result, "\n") {
		if strings.Contains(l, " unavailable (re-scanned next run): ") {
			lines = append(lines, "- "+l)
		}
	}
	if len(lines) == 0 {
		return
	}
	if len(lines) > 8 {
		lines = append(lines[:8], "- …")
	}
	ns, web := w.channelNotifiers("failures")
	if !web {
		ns = cfg.BuildNotifiers()
	}
	text := fmt.Sprintf("⚠️ cve-watch: a source did not answer in the check of %s. The check finished anyway and "+
		"will search the same period again next time; check the source if it keeps happening:\n%s",
		at.In(loc).Format("2006-01-02 15:04"), strings.Join(lines, "\n"))
	for _, n := range ns {
		if err := n.SendText("source unavailable", text, fmt.Sprintf("unavailable-%d", at.Unix())); err != nil {
			log.Printf("unavailable notice: %v", err)
		}
	}
}
