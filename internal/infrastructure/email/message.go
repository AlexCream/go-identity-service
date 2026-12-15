package email

import (
	"bytes"
	"embed"
	"fmt"
	htmltemplate "html/template"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"text/template"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

//go:embed templates/*
var templatesFS embed.FS

// emailTemplate agrupa el asunto y las plantillas HTML y texto de un correo.
type emailTemplate struct {
	subject string
	html    *htmltemplate.Template
	text    *template.Template
}

func newTemplate(subject string, name string) emailTemplate {
	return emailTemplate{
		subject: subject,
		html: htmltemplate.Must(
			htmltemplate.New(name+".html").
				Funcs(templateFuncs).
				ParseFS(templatesFS, "templates/"+name+".html"),
		),
		text: template.Must(
			template.ParseFS(templatesFS, "templates/"+name+".txt"),
		),
	}
}

var (
	verifyTemplate = newTemplate(
		"Verifica tu correo en TurismoApp",
		"verify_email",
	)

	resetTemplate = newTemplate(
		"Restablece tu contraseña de TurismoApp",
		"reset_password",
	)

	changedTemplate = newTemplate(
		"Tu contraseña de TurismoApp fue cambiada",
		"password_changed",
	)

	emailChangeConfirmTemplate = newTemplate(
		"Confirma tu nuevo correo en TurismoApp",
		"email_change_confirm",
	)

	emailChangeRequestedTemplate = newTemplate(
		"Solicitud de cambio de correo en TurismoApp",
		"email_change_requested",
	)

	emailChangedTemplate = newTemplate(
		"El correo de tu cuenta de TurismoApp cambió",
		"email_changed",
	)

	accountInvitationTemplate = newTemplate(
		"Tu cuenta de TurismoApp está lista",
		"account_invitation",
	)

	roleRequestApprovedTemplate = newTemplate(
		"Tu solicitud en TurismoApp fue aprobada",
		"role_request_approved",
	)

	roleRequestRejectedTemplate = newTemplate(
		"Tu solicitud en TurismoApp no fue aprobada",
		"role_request_rejected",
	)
)

// linkData son los datos de las plantillas que contienen un enlace.
type linkData struct {
	Name      string
	Link      string
	ExpiresIn string
}

type nameData struct {
	Name string
}

type invitationData struct {
	Name      string
	RoleLabel string
	Link      string
	ExpiresIn string
}

type roleRequestResultData struct {
	Name      string
	RoleLabel string
	Reason    string
}

type emailChangeNoticeData struct {
	Name     string
	NewEmail string
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		hours := int(d / time.Hour)

		if hours == 1 {
			return "1 hora"
		}

		return fmt.Sprintf("%d horas", hours)

	default:
		minutes := int(d.Round(time.Minute) / time.Minute)

		if minutes <= 1 {
			return "1 minuto"
		}

		return fmt.Sprintf("%d minutos", minutes)
	}
}

func buildVerificationMessage(
	from string,
	email application.VerificationEmail,
) ([]byte, error) {
	return buildMessage(from, email.To, verifyTemplate, linkData{
		Name:      email.Name,
		Link:      email.Link,
		ExpiresIn: humanDuration(email.ExpiresIn),
	})
}

func buildPasswordResetMessage(
	from string,
	email application.PasswordResetEmail,
) ([]byte, error) {
	return buildMessage(from, email.To, resetTemplate, linkData{
		Name:      email.Name,
		Link:      email.Link,
		ExpiresIn: humanDuration(email.ExpiresIn),
	})
}

func buildPasswordChangedMessage(
	from string,
	email application.PasswordChangedEmail,
) ([]byte, error) {
	return buildMessage(from, email.To, changedTemplate, nameData{
		Name: email.Name,
	})
}

// buildMessage arma un correo multipart (texto + HTML) desde una plantilla.
func buildMessage(
	from string,
	to string,
	tmpl emailTemplate,
	data any,
) ([]byte, error) {

	var textBody, htmlBody bytes.Buffer

	if err := tmpl.text.Execute(&textBody, data); err != nil {
		return nil, fmt.Errorf("render text template: %w", err)
	}

	if err := tmpl.html.Execute(&htmlBody, data); err != nil {
		return nil, fmt.Errorf("render html template: %w", err)
	}

	var body bytes.Buffer

	bodyWriter := multipart.NewWriter(&body)

	for _, part := range []struct {
		contentType string
		content     []byte
	}{
		{"text/plain; charset=UTF-8", textBody.Bytes()},
		{"text/html; charset=UTF-8", htmlBody.Bytes()},
	} {
		pw, err := bodyWriter.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.contentType},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}

		qp := quotedprintable.NewWriter(pw)

		if _, err := qp.Write(part.content); err != nil {
			return nil, err
		}

		if err := qp.Close(); err != nil {
			return nil, err
		}
	}

	if err := bodyWriter.Close(); err != nil {
		return nil, err
	}

	headers := []string{
		"From: " + from,
		"To: " + to,
		"Subject: " + mime.QEncoding.Encode("utf-8", tmpl.subject),
		"Date: " + time.Now().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: multipart/alternative; boundary=\"" +
			bodyWriter.Boundary() + "\"",
	}

	var out bytes.Buffer

	out.WriteString(strings.Join(headers, "\r\n"))
	out.WriteString("\r\n\r\n")
	out.Write(body.Bytes())

	return out.Bytes(), nil
}

// validateAddress evita inyeccion de cabeceras en destinatarios.
func validateAddress(address string) error {
	if strings.ContainsAny(address, "\r\n") {
		return fmt.Errorf("invalid email address")
	}

	if _, err := mail.ParseAddress(address); err != nil {
		return fmt.Errorf("invalid email address: %w", err)
	}

	return nil
}

func buildEmailChangeConfirmationMessage(
	from string,
	email application.EmailChangeConfirmationEmail,
) ([]byte, error) {
	return buildMessage(from, email.To, emailChangeConfirmTemplate, linkData{
		Name:      email.Name,
		Link:      email.Link,
		ExpiresIn: humanDuration(email.ExpiresIn),
	})
}

func buildEmailChangeRequestedMessage(
	from string,
	email application.EmailChangeRequestedNotice,
) ([]byte, error) {
	return buildMessage(
		from,
		email.To,
		emailChangeRequestedTemplate,
		emailChangeNoticeData{Name: email.Name, NewEmail: email.NewEmail},
	)
}

func buildEmailChangedMessage(
	from string,
	email application.EmailChangedNotice,
) ([]byte, error) {
	return buildMessage(
		from,
		email.To,
		emailChangedTemplate,
		emailChangeNoticeData{Name: email.Name, NewEmail: email.NewEmail},
	)
}

func buildAccountInvitationMessage(
	from string,
	email application.AccountInvitationEmail,
) ([]byte, error) {
	return buildMessage(from, email.To, accountInvitationTemplate, invitationData{
		Name:      email.Name,
		RoleLabel: email.RoleLabel,
		Link:      email.Link,
		ExpiresIn: humanDuration(email.ExpiresIn),
	})
}

func buildRoleRequestResultMessage(
	from string,
	email application.RoleRequestResultEmail,
) ([]byte, error) {
	tmpl := roleRequestRejectedTemplate

	if email.Approved {
		tmpl = roleRequestApprovedTemplate
	}

	return buildMessage(from, email.To, tmpl, roleRequestResultData{
		Name:      email.Name,
		RoleLabel: email.RoleLabel,
		Reason:    email.Reason,
	})
}
