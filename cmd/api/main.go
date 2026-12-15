package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	// Incluye la base de zonas horarias en el binario (las metricas cuentan los dias en
	// la hora de Baja California Sur): no depende de la imagen.
	_ "time/tzdata"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/auth/security"
	httptransport "github.com/AlexCream/go-identity-service/internal/auth/transport/http"
	"github.com/AlexCream/go-identity-service/internal/health"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/dbmigrate"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/email"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	redisstore "github.com/AlexCream/go-identity-service/internal/infrastructure/redis"
	"github.com/AlexCream/go-identity-service/internal/logging"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/AlexCream/go-identity-service/internal/outbox"
	"github.com/AlexCream/go-identity-service/internal/sessioncleanup"
	goredis "github.com/redis/go-redis/v9"
)

// redisTimeout acota cada operacion con Redis: pasado este tiempo el limitador falla abierto.
const redisTimeout = 250 * time.Millisecond

func main() {
	logging.Setup()

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	databaseURL := os.Getenv("DATABASE_URL")

	if databaseURL == "" {
		fatal("DATABASE_URL is not defined")
	}

	// AUTO_MIGRATE=true aplica las migraciones pendientes al arrancar (util en
	// contenedores con una sola instancia). Con varias instancias conviene ejecutar
	// /migrate up como un paso aparte del despliegue.
	if os.Getenv("AUTO_MIGRATE") == "true" {
		version, applied, err := dbmigrate.Up(databaseURL)
		if err != nil {
			fatalf("auto migrate: %v", err)
		}

		infof("migrations up to date (version %d, applied now: %t)", version, applied)
	}

	db, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		fatal(err)
	}

	defer db.Close()

	info("TurismoApp API connected to PostgreSQL")

	jwtIssuer := envOrDefault("JWT_ISSUER", "turismoapp-api")

	jwtTTL := envDuration("JWT_ACCESS_TOKEN_TTL", "15m")
	refreshTTL := envDuration("REFRESH_TOKEN_TTL", "720h")
	refreshReuseGrace := envDuration("REFRESH_TOKEN_REUSE_GRACE", "60s")

	signingKey, ephemeral, err := security.LoadPrivateKey(
		os.Getenv("JWT_PRIVATE_KEY_FILE"),
		os.Getenv("JWT_PRIVATE_KEY"),
		os.Getenv("JWT_ALLOW_EPHEMERAL_KEY") == "true",
	)
	if err != nil {
		fatalf("load JWT signing key: %v", err)
	}

	if ephemeral {
		warn(
			"WARNING: using an ephemeral JWT signing key (JWT_ALLOW_EPHEMERAL_KEY=true): " +
				"tokens stop being valid when the service restarts. Development only.",
		)
	}

	jwtManager, err := security.NewJWTManager(
		signingKey,
		jwtIssuer,
		jwtTTL,
	)
	if err != nil {
		fatalf("create JWT manager: %v", err)
	}

	// Tiempos cortos y sin reintentos (DEF-08-02): con las opciones por defecto de go-redis (5 s de
	// conexion y 3 reintentos por consulta) una caida de Redis volvia cada peticion de decenas de
	// segundos, porque el limitador consulta Redis varias veces por peticion antes de "fallar abierto".
	redisClient := goredis.NewClient(&goredis.Options{
		Addr:         envOrDefault("REDIS_ADDR", "127.0.0.1:50301"),
		Password:     os.Getenv("REDIS_PASSWORD"),
		DialTimeout:  redisTimeout,
		ReadTimeout:  redisTimeout,
		WriteTimeout: redisTimeout,
		MaxRetries:   -1,
	})

	defer redisClient.Close()

	if err := redisClient.Ping(ctx).Err(); err != nil {
		fatalf("connect to redis: %v", err)
	}

	info("TurismoApp API connected to Redis")

	userRepository := postgres.NewUserRepository(db)
	roleRepository := postgres.NewRoleRepository(db)
	auditRepository := postgres.NewAuditRepository(db)

	authService := application.NewService(
		application.Dependencies{
			Users:          userRepository,
			Registration:   postgres.NewRegistrationRepository(db),
			Sessions:       postgres.NewSessionRepository(db),
			Roles:          roleRepository,
			Verifications:  redisstore.NewVerificationStore(redisClient),
			PasswordResets: redisstore.NewPasswordResetStore(redisClient),
			EmailChanges:   postgres.NewEmailChangeRepository(db),
			AdminUsers:     postgres.NewAdminUserRepository(db),
			Accounts:       postgres.NewAccountRepository(db),
			RoleRequests:   postgres.NewRoleRequestRepository(db),
			Consents:       postgres.NewConsentRepository(db),
			Mailer:         newMailer(),
			PasswordHasher: security.NewBcryptHasher(12),
			TokenManager:   jwtManager,

			RefreshSuccessors: redisstore.NewRefreshSuccessorStore(redisClient),
			Audit:             auditRepository,
		},
		application.Config{
			RefreshTokenTTL:   refreshTTL,
			RefreshReuseGrace: refreshReuseGrace,
			EmailVerificationURL: envOrDefault(
				"EMAIL_VERIFICATION_URL",
				"http://localhost:50320/verify-email",
			),
			EmailVerificationTTL: envDuration(
				"EMAIL_VERIFICATION_TTL",
				"30m",
			),
			EmailVerificationCooldown: envDuration(
				"EMAIL_VERIFICATION_COOLDOWN",
				"60s",
			),
			PasswordResetURL: envOrDefault(
				"PASSWORD_RESET_URL",
				"http://localhost:50320/reset-password",
			),
			PasswordResetTTL: envDuration(
				"PASSWORD_RESET_TTL",
				"30m",
			),
			PasswordResetCooldown: envDuration(
				"PASSWORD_RESET_COOLDOWN",
				"60s",
			),
			EmailChangeURL: envOrDefault(
				"EMAIL_CHANGE_URL",
				"http://localhost:50320/confirm-email",
			),
			EmailChangeTTL: envDuration(
				"EMAIL_CHANGE_TTL",
				"30m",
			),
			EmailChangeCooldown: envDuration(
				"EMAIL_CHANGE_COOLDOWN",
				"60s",
			),
			AccountInvitationTTL: envDuration(
				"ACCOUNT_INVITATION_TTL",
				"72h",
			),
			TermsVersion: envOrDefault(
				"LEGAL_TERMS_VERSION",
				application.DefaultLegalVersion,
			),
			PrivacyNoticeVersion: envOrDefault(
				"LEGAL_PRIVACY_NOTICE_VERSION",
				application.DefaultLegalVersion,
			),
		},
	)

	authHandler := httptransport.NewHandler(authService)

	adminUserHandler := httptransport.NewAdminUserHandler(authService)

	roleRequestHandler := httptransport.NewRoleRequestHandler(authService)

	ownerHandler := httptransport.NewOwnerHandler(authService)

	consentHandler := httptransport.NewConsentHandler(authService)

	sessionHandler := httptransport.NewSessionHandler(authService)

	minGroupSize, err := strconv.Atoi(envOrDefault("METRICS_MIN_GROUP_SIZE", "5"))
	if err != nil {
		fatalf("invalid METRICS_MIN_GROUP_SIZE: %v", err)
	}

	metricsService, err := application.NewMetricsService(
		postgres.NewMetricsRepository(db),
		minGroupSize,
	)
	if err != nil {
		fatal(err)
	}

	metricsHandler := httptransport.NewMetricsHandler(metricsService)

	// IP real del cliente (detras de los proxies de TRUSTED_PROXIES): la usan los limites
	// de peticiones y el registro de sesiones.
	ipResolver, err := middleware.NewClientIPResolver(
		strings.Split(os.Getenv("TRUSTED_PROXIES"), ","),
	)
	if err != nil {
		fatalf("invalid TRUSTED_PROXIES: %v", err)
	}

	// Limites de peticiones (Redis). RATE_LIMIT_ENABLED=false los desactiva.
	globalRateLimit := middleware.Passthrough

	if envOrDefault("RATE_LIMIT_ENABLED", "true") != "false" {
		limits, global := buildRateLimits(
			redisstore.NewRateLimiter(redisClient),
			ipResolver,
		)

		authHandler.WithRateLimits(limits)
		roleRequestHandler.WithRateLimits(limits)

		globalRateLimit = global
	} else {
		warn("rate limiting is DISABLED")
	}

	roleHandler := httptransport.NewRoleHandler(
		application.NewRoleService(userRepository, roleRepository).WithAudit(auditRepository),
	)

	requireAuth := middleware.RequireAuth(jwtManager)

	requireAdmin := func(next http.Handler) http.Handler {
		return requireAuth(
			middleware.RequireRole(
				roleRepository,
				application.AdministratorRole,
			)(next),
		)
	}

	// Personal que gestiona roles y consulta propietarios: administradores y soporte
	// (este ultimo solo asigna el rol PROPIETARY; lo aplica el servicio).
	requireStaff := func(next http.Handler) http.Handler {
		return requireAuth(
			middleware.RequireRole(
				roleRepository,
				application.AdministratorRole,
				application.SupportRole,
			)(next),
		)
	}

	// Consulta de cuentas propietarias: ademas del personal, el editor, porque en el panel
	// elige la cuenta propietaria al registrar un negocio (CU-51). No se amplia requireStaff
	// porque tambien protege la gestion de roles.
	requireOwnerReaders := func(next http.Handler) http.Handler {
		return requireAuth(
			middleware.RequireRole(
				roleRepository,
				application.AdministratorRole,
				application.SupportRole,
				application.EditorRole,
			)(next),
		)
	}

	// Solo el administrador consulta las metricas de uso (CU-37, COM-RF-MET-03).
	requireMetrics := func(next http.Handler) http.Handler {
		return requireAuth(
			middleware.RequireRole(
				roleRepository,
				application.AdministratorRole,
			)(next),
		)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		pingCtx, cancel := context.WithTimeout(
			r.Context(),
			2*time.Second,
		)
		defer cancel()

		if err := db.Ping(pingCtx); err != nil {
			http.Error(
				w,
				"database unavailable",
				http.StatusServiceUnavailable,
			)

			return
		}

		w.WriteHeader(http.StatusOK)
	})

	// Detalle de salud por componente (sin autenticacion; /health sigue siendo el liveness).
	mux.HandleFunc("GET "+health.Path, newHealthChecker(db, redisClient).Handler())

	authHandler.RegisterRoutes(mux, requireAuth)
	httptransport.RegisterJWKS(mux, jwtManager)
	roleHandler.RegisterRoutes(mux, requireAdmin, requireStaff)
	roleRequestHandler.RegisterRoutes(mux, requireAuth, requireStaff)
	adminUserHandler.RegisterRoutes(mux, requireAdmin)
	httptransport.NewAuditHandler(authService).RegisterRoutes(mux, requireAdmin)
	ownerHandler.RegisterRoutes(mux, requireOwnerReaders)
	consentHandler.RegisterRoutes(mux, requireAuth)
	sessionHandler.RegisterRoutes(mux, requireAuth)
	metricsHandler.RegisterRoutes(mux, requireMetrics)

	// Consultas de otros servicios (COM-RF-IDE-19). Sin INTERNAL_API_TOKEN no se registran.
	if internalToken := os.Getenv("INTERNAL_API_TOKEN"); internalToken != "" {
		httptransport.NewInternalHandler(authService).RegisterRoutes(
			mux,
			middleware.RequireInternalToken(internalToken),
		)
	} else {
		slog.Warn("INTERNAL_API_TOKEN is not defined: internal routes for other services are disabled")
	}

	// Avisos a contenido (COM-RF-NEG-08). Sin CONTENT_URL se siguen guardando y se envian
	// cuando se configure.
	if contentURL := os.Getenv("CONTENT_URL"); contentURL != "" {
		outboxRepository := postgres.NewOutboxRepository(db)
		wake := make(chan struct{}, 1)

		dispatcher := &outbox.Dispatcher{
			Store:    outboxRepository,
			Sender:   outbox.NewContentSender(contentURL, jwtManager),
			Interval: envDuration("OUTBOX_INTERVAL", "15s"),
			Wake:     wake,
		}

		// Un aviso confirmado se envia en el acto (LISTEN/NOTIFY); el intervalo queda para
		// los reintentos y por si se pierde la escucha.
		go outboxRepository.Listen(ctx, wake)
		go dispatcher.Run(ctx)

		infof("sending notices to the content service at %s", contentURL)
	} else {
		warn(
			"CONTENT_URL is not defined: notices for the content service are stored but not sent",
		)
	}

	// Limpieza de sesiones vencidas o revocadas: sin ella user_sessions crece con cada
	// renovacion de token. SESSION_RETENTION es cuanto se conservan antes de borrarlas.
	sessionCleaner := &sessioncleanup.Cleaner{
		Store:     postgres.NewSessionRepository(db),
		Interval:  envDuration("SESSION_CLEANUP_INTERVAL", "1h"),
		Retention: envDuration("SESSION_RETENTION", "168h"),
	}

	go sessionCleaner.Run(ctx)

	cors := middleware.CORS(
		strings.Split(
			os.Getenv("CORS_ALLOWED_ORIGINS"),
			",",
		),
	)

	server := &http.Server{
		Addr: ":" + envOrDefault("PORT", "50310"),
		Handler: logging.Middleware(middleware.SecurityHeaders(cors(globalRateLimit(
			middleware.BodyLimit(middleware.DefaultMaxBodyBytes)(
				middleware.ClientIPContext(ipResolver)(mux),
			),
		)))),

		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()

		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			infof("server shutdown: %v", err)
		}
	}()

	infof("TurismoApp API listening on %s", server.Addr)

	if err := server.ListenAndServe(); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {

		fatal(err)
	}

	info("TurismoApp API stopped")
}

func envOrDefault(key string, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return fallback
}

func envDuration(key string, fallback string) time.Duration {
	value := envOrDefault(key, fallback)

	duration, err := time.ParseDuration(value)
	if err != nil {
		fatalf("invalid %s: %v", key, err)
	}

	return duration
}

// newMailer usa SMTP si esta configurado; si no, solo escribe el enlace en el log.
func newMailer() application.EmailSender {
	// Direccion publica de las imagenes de los correos (logo).
	email.SetMediaBaseURL(os.Getenv("EMAIL_MEDIA_BASE_URL"))

	host := os.Getenv("SMTP_HOST")

	if host == "" {
		warn(
			"SMTP_HOST is not defined: verification links will only be logged",
		)

		return email.LogSender{}
	}

	port, err := strconv.Atoi(envOrDefault("SMTP_PORT", "587"))
	if err != nil {
		fatalf("invalid SMTP_PORT: %v", err)
	}

	sender, err := email.NewSMTPSender(email.SMTPConfig{
		Host:     host,
		Port:     port,
		Username: os.Getenv("SMTP_USERNAME"),
		Password: os.Getenv("SMTP_PASSWORD"),
		From: envOrDefault(
			"SMTP_FROM",
			"TurismoApp <no-reply@example.local>",
		),
	})
	if err != nil {
		fatalf("create SMTP sender: %v", err)
	}

	return sender
}

// Ayudantes de registro del arranque: todo sale en JSON por slog (DEF-044-06-09).

func info(args ...any) { slog.Info(strings.TrimSpace(fmt.Sprint(args...))) }

func infof(format string, args ...any) { slog.Info(fmt.Sprintf(format, args...)) }

func warn(args ...any) { slog.Warn(strings.TrimSpace(fmt.Sprint(args...))) }

func warnf(format string, args ...any) { slog.Warn(fmt.Sprintf(format, args...)) }

func fatal(args ...any) {
	slog.Error(strings.TrimSpace(fmt.Sprint(args...)))
	os.Exit(1)
}

func fatalf(format string, args ...any) {
	slog.Error(fmt.Sprintf(format, args...))
	os.Exit(1)
}
