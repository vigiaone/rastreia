package watch

import (
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Notifier sends alerts to one channel, configured in [notifiers.<name>].
type Notifier interface {
	Name() string
	Send(findings []*Finding) error
	// SendText sends a plain message (daily summary); key makes retries idempotent where supported.
	SendText(subject, text, key string) error
}

var notifierKinds = map[string]func(Table) Notifier{
	"mastodon":   func(c Table) Notifier { return &Mastodon{c} },
	"mattermost": func(c Table) Notifier { return &Mattermost{c} },
	"email":      func(c Table) Notifier { return &Email{c} },
}

// Notifiers builds the enabled notifiers, in a stable order.
func (c *Config) BuildNotifiers() []Notifier {
	var out []Notifier
	for _, name := range []string{"mastodon", "mattermost", "email"} {
		if t, ok := c.Notifiers[name]; ok && t.Enabled() {
			out = append(out, notifierKinds[name](t))
		}
	}
	return out
}

// ---------------------------------------------------------------- Mastodon

// Mastodon posts one status per finding (a direct message by default).
type Mastodon struct{ cfg Table }

func (m *Mastodon) Name() string { return "mastodon" }

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func (m *Mastodon) Send(findings []*Finding) error {
	instance := strings.TrimRight(m.cfg.Str("instance", ""), "/")
	token, err := m.cfg.Secret("token")
	if err != nil {
		return err
	}
	mention := m.cfg.Str("mention", "")
	limit := m.cfg.Int("max_chars", 500)
	markdown := m.cfg.Bool("markdown", false)
	for i, f := range findings {
		var text string
		if markdown {
			head := ""
			if mention != "" {
				head = mention + "\n\n"
			}
			text = head + FormatMarkdown(f, limit-runeLen(head))
		} else {
			head := Headline(f) + "\n\n"
			if mention != "" {
				head = mention + " " + head
			}
			text = head + FormatItem(f, limit, limit-runeLen(head))
		}
		data := map[string]string{"status": cut(text, limit), "visibility": m.cfg.Str("visibility", "direct"), "language": "en"}
		if markdown {
			data["content_type"] = "text/markdown"
		}
		if _, _, err := do(instance+"/api/v1/statuses", req{method: "POST", data: data,
			headers: map[string]string{"Authorization": "Bearer " + token, "Idempotency-Key": "cve-watch-" + f.ID}}); err != nil {
			return err
		}
		if i < len(findings)-1 {
			sleep(time.Second)
		}
	}
	return nil
}

func (m *Mastodon) SendText(subject, text, key string) error {
	instance := strings.TrimRight(m.cfg.Str("instance", ""), "/")
	token, err := m.cfg.Secret("token")
	if err != nil {
		return err
	}
	status := text
	if mention := m.cfg.Str("mention", ""); mention != "" {
		status = mention + " " + text
	}
	_, _, err = do(instance+"/api/v1/statuses", req{method: "POST",
		data:    map[string]string{"status": cut(status, m.cfg.Int("max_chars", 500)), "visibility": m.cfg.Str("visibility", "direct")},
		headers: map[string]string{"Authorization": "Bearer " + token, "Idempotency-Key": "cve-watch-" + key}})
	return err
}

// ---------------------------------------------------------------- Mattermost

// Mattermost (or a Slack-compatible incoming webhook) gets one message per run.
type Mattermost struct{ cfg Table }

func (m *Mattermost) Name() string { return "mattermost" }

var mmSpecial = regexp.MustCompile("([\\\\`*_{}\\[\\]()#+!|>~-])")

// bareURL is a line that is only a link with no markdown in it. A line from a source
// that starts with https:// but carries [ ] ( ) or the like is escaped like any text.
var bareURL = regexp.MustCompile("^https://[^\\s\\[\\]()<>!*`\\\\]+$")

// MMEscape escapes Markdown so third-party text can't inject links, images or
// formatting. Bare URL lines (our own advisory links) stay clickable.
func MMEscape(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if !bareURL.MatchString(l) {
			lines[i] = mmSpecial.ReplaceAllString(l, `\$1`)
		}
	}
	return strings.Join(lines, "\n")
}

func (m *Mattermost) payload(text string) map[string]string {
	p := map[string]string{"text": text}
	for _, k := range []string{"channel", "username", "icon_url"} {
		if v := m.cfg.Str(k, ""); v != "" {
			p[k] = v
		}
	}
	return p
}

func (m *Mattermost) Send(findings []*Finding) error {
	hook, err := m.cfg.Secret("webhook_url")
	if err != nil {
		return err
	}
	items := make([]string, len(findings))
	for i, f := range findings {
		items[i] = MMEscape(FormatItem(f, 500, 0))
	}
	noun := "vulnerabilities"
	if len(findings) == 1 {
		noun = "vulnerability"
	}
	text := fmt.Sprintf("#### :rotating_light: %d critical %s\n\n%s", len(findings), noun, strings.Join(items, "\n\n"))
	_, _, err = do(hook, req{method: "POST", data: m.payload(text)})
	return err
}

func (m *Mattermost) SendText(subject, text, key string) error {
	hook, err := m.cfg.Secret("webhook_url")
	if err != nil {
		return err
	}
	_, _, err = do(hook, req{method: "POST", data: m.payload(text)})
	return err
}

// ---------------------------------------------------------------- e-mail

// Email sends one message per run over SMTP (STARTTLS on 587, implicit TLS on 465).
type Email struct{ cfg Table }

func (e *Email) Name() string { return "email" }

func (e *Email) Send(findings []*Finding) error {
	var ids []string
	for _, f := range findings[:min(3, len(findings))] {
		ids = append(ids, f.ID)
	}
	more := ""
	if len(findings) > 3 {
		more = " …"
	}
	items := make([]string, len(findings))
	for i, f := range findings {
		items[i] = FormatItem(f, 1000, 0)
	}
	return e.send(fmt.Sprintf("%d critical: %s%s", len(findings), strings.Join(ids, ", "), more), strings.Join(items, "\n\n")+"\n")
}

func (e *Email) SendText(subject, text, key string) error { return e.send(subject, text+"\n") }

// headerSafe drops CR/LF so config or finding text can never add a header.
func headerSafe(s string) string { return strings.NewReplacer("\r", "", "\n", " ").Replace(s) }

func (e *Email) send(subject, body string) error {
	c := e.cfg
	host := c.Str("host", "")
	port := c.Int("port", 587)
	from := c.Str("from", "")
	to := c.Strings("to", nil)
	if host == "" || from == "" || len(to) == 0 {
		return fmt.Errorf("email: host, from and to are required")
	}
	fromAddr, err := mailAddr(from)
	if err != nil {
		return err
	}
	var rcpts []string
	for _, t := range to {
		a, err := mailAddr(t)
		if err != nil {
			return err
		}
		rcpts = append(rcpts, a)
	}
	msg := "From: " + headerSafe(from) + "\r\n" +
		"To: " + headerSafe(strings.Join(to, ", ")) + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", headerSafe(c.Str("subject_prefix", "[cve-watch]")+" "+subject)) + "\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n")

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	if port == 465 {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("email: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("email: %v", err)
	}
	defer cl.Close()
	if port != 465 && c.Bool("starttls", true) {
		if err := cl.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("email: starttls: %v", err)
		}
	}
	if user := c.Str("username", ""); user != "" {
		pass, err := c.Secret("password")
		if err != nil {
			return err
		}
		if err := cl.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
			return fmt.Errorf("email: auth: %v", err)
		}
	}
	if err := cl.Mail(fromAddr); err != nil {
		return fmt.Errorf("email: %v", err)
	}
	for _, r := range rcpts {
		if err := cl.Rcpt(r); err != nil {
			return fmt.Errorf("email: %v", err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("email: %v", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("email: %v", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("email: %v", err)
	}
	return cl.Quit()
}

// mailAddr takes the bare address out of "Name <addr>".
func mailAddr(s string) (string, error) {
	if i, j := strings.LastIndex(s, "<"), strings.LastIndex(s, ">"); i >= 0 && j > i {
		s = s[i+1 : j]
	}
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "@") || strings.ContainsAny(s, "\r\n <>") {
		return "", fmt.Errorf("email: bad address %q", s)
	}
	return s, nil
}
