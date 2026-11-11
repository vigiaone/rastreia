package watch

import (
	"fmt"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Notification channel kinds, declared as data: the panel builds its form and its
// checks from Fields, and the worker builds the Notifier from the values. Adding a kind
// (Slack, Telegram, ntfy, a signed webhook...) is one Kind here plus its Notifier in
// notify.go; no page changes. TestKindsContract runs the same checks on every kind.

// FieldType says how a field is typed in, checked and stored.
type FieldType string

const (
	FText   FieldType = "text"   // one line
	FURL    FieldType = "url"    // https:// (http:// only to this machine)
	FSecret FieldType = "secret" // sealed for the worker, never shown back
	FEmail  FieldType = "email"  // one address
	FEmails FieldType = "emails" // one address per line
	FInt    FieldType = "int"    // within Min..Max
	FBool   FieldType = "bool"   // a checkbox
	FSelect FieldType = "select" // one of Options
)

// Field is one setting of a kind.
type Field struct {
	Key      string
	Type     FieldType
	Label    map[string]string // pt, en
	Help     map[string]string
	Required bool
	Default  string
	Options  []string // FSelect
	Min, Max int      // FInt
	// Destination: where the kind's secrets are sent (instance, SMTP host...). Secrets
	// are sealed bound to these values; change one and the secrets must be typed again.
	Destination bool
}

// Kind is one sort of channel.
type Kind struct {
	Name   string
	Label  string
	About  map[string]string // one line, pt and en
	Fields []Field
	// Soon: shown on the panel as coming, not selectable yet.
	Soon bool
}

func l(pt, en string) map[string]string { return map[string]string{"pt": pt, "en": en} }

// Kinds lists every kind, in the order the panel offers them.
var Kinds = []Kind{
	{Name: "mastodon", Label: "Mastodon", About: l("DM ou post de uma conta robô", "a DM or post from a bot account"), Fields: []Field{
		{Key: "instance", Type: FURL, Required: true, Destination: true, Label: l("Instância", "Instance"), Help: l("Ex.: https://bolha.us", "E.g. https://bolha.us")},
		{Key: "token", Type: FSecret, Required: true, Label: l("Token da conta (write:statuses)", "Account token (write:statuses)"), Help: l("Conta robô, com escopo só de postar.", "A bot account, scoped to posting only.")},
		{Key: "mention", Type: FText, Label: l("Mencionar", "Mention"), Help: l("Quem recebe a DM, ex.: @gutocarvalho", "Who gets the DM, e.g. @someone")},
		{Key: "visibility", Type: FSelect, Default: "direct", Options: []string{"direct", "private", "unlisted", "public"}, Label: l("Visibilidade", "Visibility"), Help: l("direct = DM.", "direct = DM.")},
		{Key: "max_chars", Type: FInt, Default: "500", Min: 100, Max: 100000, Label: l("Limite de caracteres", "Character limit"), Help: l("O da instância (bolha.us: 1200).", "The instance's (bolha.us: 1200).")},
		{Key: "markdown", Type: FBool, Label: l("Markdown", "Markdown"), Help: l("Para glitch-soc e forks; no Mastodon comum aparece cru.", "For glitch-soc and forks; vanilla Mastodon shows it raw.")},
	}},
	{Name: "mattermost", Label: "Mattermost", About: l("webhook de entrada (também Slack)", "incoming webhook (Slack-compatible too)"), Fields: []Field{
		{Key: "webhook_url", Type: FSecret, Required: true, Label: l("URL do webhook", "Webhook URL"), Help: l("A URL carrega o segredo: fica selada como os tokens.", "The URL carries the secret: sealed like tokens.")},
		{Key: "channel", Type: FText, Label: l("Canal", "Channel"), Help: l("Opcional; vazio = o do webhook.", "Optional; empty = the webhook's.")},
		{Key: "username", Type: FText, Default: "cve-watch", Label: l("Nome de quem posta", "Post as")},
		{Key: "icon_url", Type: FURL, Label: l("Ícone", "Icon URL")},
	}},
	{Name: "email", Label: "E-mail", About: l("SMTP com STARTTLS (587) ou TLS (465)", "SMTP with STARTTLS (587) or TLS (465)"), Fields: []Field{
		{Key: "host", Type: FText, Required: true, Destination: true, Label: l("Servidor SMTP", "SMTP host")},
		{Key: "port", Type: FInt, Default: "587", Min: 1, Max: 65535, Destination: true, Label: l("Porta", "Port"), Help: l("587 = STARTTLS, 465 = TLS.", "587 = STARTTLS, 465 = TLS.")},
		{Key: "username", Type: FText, Destination: true, Label: l("Usuário", "User")},
		{Key: "password", Type: FSecret, Label: l("Senha", "Password")},
		{Key: "from", Type: FText, Required: true, Label: l("De", "From"), Help: l("Ex.: cve-watch <alertas@exemplo.org>", "E.g. cve-watch <alerts@example.org>")},
		{Key: "to", Type: FEmails, Required: true, Label: l("Para (um por linha)", "To (one per line)")},
		{Key: "subject_prefix", Type: FText, Default: "[cve-watch]", Label: l("Prefixo do assunto", "Subject prefix")},
	}},
	{Name: "slack", Label: "Slack", Soon: true, About: l("webhook de entrada", "incoming webhook")},
	{Name: "telegram", Label: "Telegram", Soon: true, About: l("bot + chat id", "bot + chat id")},
	{Name: "ntfy", Label: "ntfy", Soon: true, About: l("tópico, com token opcional", "topic, optional token")},
	{Name: "webhook", Label: "Webhook", Soon: true, About: l("JSON assinado (HMAC)", "signed JSON (HMAC)")},
}

// KindByName finds a kind that can be used now.
func KindByName(name string) (Kind, bool) {
	for _, k := range Kinds {
		if k.Name == name && !k.Soon {
			return k, true
		}
	}
	return Kind{}, false
}

// Binding is what a secret field of this kind is sealed for: the kind, the field and the
// destination values (in field order). A sealed secret only opens where this matches.
func (k Kind) Binding(field string, settings map[string]string) string {
	parts := []string{k.Name, field}
	for _, f := range k.Fields {
		if f.Destination {
			parts = append(parts, f.Key+"="+settings[f.Key])
		}
	}
	return strings.Join(parts, "|")
}

// CredentialBinding is what a source credential is sealed for.
func CredentialBinding(service string) string { return "credential|" + service }

// FieldError is a field that did not pass, with a message key for the page.
type FieldError struct{ Key, Msg string }

func printableLine(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return utf8.ValidString(s)
}

func secureURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	h := u.Hostname()
	return u.Scheme == "https" || (u.Scheme == "http" && (h == "127.0.0.1" || h == "localhost" || h == "::1"))
}

// Check validates values for a kind. Secrets in keep (already saved, left empty on the
// form) count as present. It returns the cleaned values (defaults filled, lists one per
// line, spaces trimmed).
func (k Kind) Check(values map[string]string, keep map[string]bool) (map[string]string, []FieldError) {
	out := map[string]string{}
	var errs []FieldError
	for _, f := range k.Fields {
		v := strings.TrimSpace(strings.ReplaceAll(values[f.Key], "\r", ""))
		if v == "" && f.Default != "" && f.Type != FSecret {
			v = f.Default
		}
		if v == "" {
			if f.Required && !(f.Type == FSecret && keep[f.Key]) {
				errs = append(errs, FieldError{f.Key, "e_required"})
			}
			continue
		}
		bad := func(msg string) { errs = append(errs, FieldError{f.Key, msg}) }
		if utf8.RuneCountInString(v) > 2000 {
			bad("e_too_long")
			continue
		}
		switch f.Type {
		case FText, FSecret:
			if !printableLine(v) || strings.Contains(v, "\n") {
				bad("e_line")
			}
		case FURL:
			if !secureURL(v) {
				bad("e_url")
			}
		case FEmail:
			if _, err := mail.ParseAddress(v); err != nil {
				bad("e_email")
			}
		case FEmails:
			var list []string
			for _, a := range strings.Split(v, "\n") {
				if a = strings.TrimSpace(a); a == "" {
					continue
				}
				if _, err := mail.ParseAddress(a); err != nil || len(list) >= 20 {
					bad("e_email")
					break
				}
				list = append(list, a)
			}
			v = strings.Join(list, "\n")
		case FInt:
			n, err := strconv.Atoi(v)
			if err != nil || n < f.Min || n > f.Max {
				bad("e_int")
			}
		case FBool:
			if v != "1" {
				v = ""
			}
		case FSelect:
			if !slices.Contains(f.Options, v) {
				bad("e_select")
			}
		}
		if v != "" {
			out[f.Key] = v
		}
	}
	if k.Name == "email" { // the from line, as SMTP will read it
		if _, err := mail.ParseAddress(out["from"]); out["from"] != "" && err != nil {
			errs = append(errs, FieldError{"from", "e_email"})
		}
	}
	return out, errs
}

// Table turns a channel's values (secrets already opened by the worker) into the table
// its Notifier reads: plain fields as they are, secrets under "_"+key (Table.Secret).
func (k Kind) Table(values map[string]string) Table {
	t := Table{}
	for _, f := range k.Fields {
		v, ok := values[f.Key]
		if !ok {
			continue
		}
		switch f.Type {
		case FSecret:
			t["_"+f.Key] = v
		case FInt:
			n, _ := strconv.Atoi(v)
			t[f.Key] = int64(n)
		case FBool:
			t[f.Key] = v == "1"
		case FEmails:
			var list []any
			for _, a := range strings.Split(v, "\n") {
				list = append(list, a)
			}
			t[f.Key] = list
		default:
			t[f.Key] = v
		}
	}
	return t
}

// Build makes the channel's Notifier.
func (k Kind) Build(values map[string]string) (Notifier, error) {
	mk, ok := notifierKinds[k.Name]
	if !ok {
		return nil, fmt.Errorf("no notifier for kind %q", k.Name)
	}
	return mk(k.Table(values)), nil
}

// FromConfig reads a [notifiers.<kind>] table of config.toml as channel values, with
// its *_env secrets read from the environment: what "import from config.toml" saves.
func (k Kind) FromConfig(t Table) (map[string]string, error) {
	values := map[string]string{}
	for _, f := range k.Fields {
		switch f.Type {
		case FSecret:
			if t.Str(f.Key+"_env", "") == "" {
				continue
			}
			v, err := t.Secret(f.Key)
			if err != nil {
				return nil, err
			}
			values[f.Key] = v
		case FBool:
			if t.Bool(f.Key, false) {
				values[f.Key] = "1"
			}
		case FInt:
			if _, ok := t[f.Key]; ok {
				values[f.Key] = strconv.Itoa(t.Int(f.Key, 0))
			}
		case FEmails:
			values[f.Key] = strings.Join(t.Strings(f.Key, nil), "\n")
		default:
			if v := t.Str(f.Key, ""); v != "" {
				values[f.Key] = v
			}
		}
	}
	return values, nil
}
