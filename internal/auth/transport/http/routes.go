package httptransport

import "net/http"

// RateLimits son los middlewares de limite de peticiones por tipo de endpoint.
// Un campo nil significa "sin limite" para esa ruta.
type RateLimits struct {
	// SignUp y ForgotPassword: se limitan por IP (y por correo en ForgotPassword).
	SignUp         func(http.Handler) http.Handler
	ForgotPassword func(http.Handler) http.Handler

	// Login: por IP y por correo, para frenar fuerza bruta contra una cuenta.
	Login func(http.Handler) http.Handler

	// Refresh: por IP.
	Refresh func(http.Handler) http.Handler

	// TokenAction: endpoints que consumen un token de un correo
	// (verify-email, reset-password, confirm-email-change), por IP.
	TokenAction func(http.Handler) http.Handler

	// Sensitive: endpoints autenticados que piden la contrasena actual
	// (change-password, email-change). Se limitan por usuario, no por IP, y
	// se ejecutan despues de RequireAuth.
	Sensitive func(http.Handler) http.Handler

	// RoleRequest: solicitudes de cambio de rol, por usuario (se ejecuta despues de
	// RequireAuth).
	RoleRequest func(http.Handler) http.Handler
}

// WithRateLimits activa los limites de peticiones en las rutas del handler.
func (h *Handler) WithRateLimits(limits RateLimits) *Handler {
	h.limits = limits

	return h
}

// limited envuelve el handler con el limite indicado, si existe.
func limited(
	limit func(http.Handler) http.Handler,
	handler http.HandlerFunc,
) http.Handler {
	if limit == nil {
		return handler
	}

	return limit(handler)
}

func (h *Handler) RegisterRoutes(
	mux *http.ServeMux,
	requireAuth func(http.Handler) http.Handler,
) {
	l := h.limits

	mux.Handle("POST /api/v1/auth/signup", limited(l.SignUp, h.SignUp))
	mux.Handle("POST /api/v1/auth/login", limited(l.Login, h.Login))
	mux.Handle("POST /api/v1/auth/refresh", limited(l.Refresh, h.Refresh))
	mux.HandleFunc("POST /api/v1/auth/logout", h.Logout)

	mux.Handle(
		"POST /api/v1/auth/verify-email",
		limited(l.TokenAction, h.VerifyEmail),
	)

	mux.Handle(
		"POST /api/v1/auth/verify-email/resend",
		requireAuth(http.HandlerFunc(h.ResendVerificationEmail)),
	)

	mux.Handle(
		"POST /api/v1/auth/forgot-password",
		limited(l.ForgotPassword, h.ForgotPassword),
	)

	mux.Handle(
		"POST /api/v1/auth/reset-password",
		limited(l.TokenAction, h.ResetPassword),
	)

	mux.Handle(
		"POST /api/v1/auth/change-password",
		requireAuth(limited(l.Sensitive, h.ChangePassword)),
	)

	mux.Handle(
		"POST /api/v1/auth/confirm-email-change",
		limited(l.TokenAction, h.ConfirmEmailChange),
	)

	mux.Handle(
		"POST /api/v1/users/me/email-change",
		requireAuth(limited(l.Sensitive, h.RequestEmailChange)),
	)

	mux.Handle(
		"GET /api/v1/users/me/email-change",
		requireAuth(http.HandlerFunc(h.GetPendingEmailChange)),
	)

	mux.Handle(
		"DELETE /api/v1/users/me/email-change",
		requireAuth(http.HandlerFunc(h.CancelEmailChange)),
	)

	mux.Handle(
		"GET /api/v1/users/me",
		requireAuth(http.HandlerFunc(h.Me)),
	)

	mux.Handle(
		"PATCH /api/v1/users/me",
		requireAuth(http.HandlerFunc(h.UpdateProfile)),
	)

	mux.Handle(
		"DELETE /api/v1/users/me",
		requireAuth(limited(l.Sensitive, h.DeleteAccount)),
	)
}
