package application

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// MetricsTimeZone es la zona en que se cuentan los dias de las metricas. Debe coincidir
// con la del disparador de user_activity_days (migracion 11) y con la de contenido.
const MetricsTimeZone = "America/Mazatlan"

// Metricas de usuarios por residencia.
const (
	// ResidenceActive son las cuentas que usaron las aplicaciones en el periodo.
	ResidenceActive = "active"
	// ResidenceNew son las cuentas creadas en el periodo.
	ResidenceNew = "new"
	// ResidenceRegistered son todas las cuentas vigentes, sin importar el periodo.
	ResidenceRegistered = "registered"
)

// Agrupaciones por residencia.
const (
	GroupByCountry = "country"
	// GroupByState agrupa a los residentes de Mexico por estado.
	GroupByState = "state"
)

// Agrupaciones de una serie.
const (
	GranularityDay   = "day"
	GranularityWeek  = "week"
	GranularityMonth = "month"
)

const (
	metricsDateLayout = "2006-01-02"

	DefaultMetricsPeriodDays = 30
	MaxMetricsPeriodDays     = 366

	// DefaultMinGroupSize es el tamano minimo de un grupo de residencia para mostrarlo por
	// separado; los menores se suman como ocultos (COM-RN-47).
	DefaultMinGroupSize = 5
)

// Period es un rango de dias completos, ambos incluidos, en MetricsTimeZone.
type Period struct {
	From time.Time
	To   time.Time
}

// End es el instante en que termina el periodo (la medianoche del dia siguiente a To).
func (p Period) End() time.Time {
	return p.To.AddDate(0, 0, 1)
}

// Days es el numero de dias del periodo, contado sobre fechas de calendario.
func (p Period) Days() int {
	from := time.Date(p.From.Year(), p.From.Month(), p.From.Day(), 0, 0, 0, 0, time.UTC)
	to := time.Date(p.To.Year(), p.To.Month(), p.To.Day(), 0, 0, 0, 0, time.UTC)

	return int(to.Sub(from).Hours()/24) + 1
}

// Previous es el periodo de la misma duracion que termina el dia anterior a From.
func (p Period) Previous() Period {
	return Period{
		From: p.From.AddDate(0, 0, -p.Days()),
		To:   p.From.AddDate(0, 0, -1),
	}
}

func (p Period) FromDate() string { return p.From.Format(metricsDateLayout) }
func (p Period) ToDate() string   { return p.To.Format(metricsDateLayout) }

// MarshalJSON presenta el periodo con fechas sin hora.
func (p Period) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		From string `json:"from"`
		To   string `json:"to"`
		Days int    `json:"days"`
	}{p.FromDate(), p.ToDate(), p.Days()})
}

// UserCounter es una cifra del periodo y la del periodo anterior.
type UserCounter struct {
	Total    int64 `json:"total"`
	Previous int64 `json:"previous"`
}

// UserPoint son los usuarios activos y nuevos de un tramo de la serie.
type UserPoint struct {
	// Date es el primer dia del tramo.
	Date   string `json:"date"`
	Active int64  `json:"active"`
	New    int64  `json:"new"`
}

// UserMetrics son las cifras de usuarios de las aplicaciones en un periodo. Solo cuentan
// las cuentas de viajeros y propietarios: el personal interno no se incluye.
type UserMetrics struct {
	Period         Period      `json:"period"`
	PreviousPeriod Period      `json:"previous_period"`
	Granularity    string      `json:"granularity"`
	Active         UserCounter `json:"active"`
	New            UserCounter `json:"new"`
	// Registered son las cuentas vigentes hoy.
	Registered int64       `json:"registered"`
	Series     []UserPoint `json:"series"`
}

// ResidenceGroup es el numero de usuarios de un pais o estado.
type ResidenceGroup struct {
	Code  string  `json:"code"`
	Name  *string `json:"name"`
	Count int64   `json:"count"`
}

// SuppressedGroups resume los grupos ocultos por ser demasiado pequenos.
type SuppressedGroups struct {
	Groups int   `json:"groups"`
	Count  int64 `json:"count"`
}

// ResidenceMetrics son los usuarios agrupados por residencia (COM-RF-MET-02).
type ResidenceMetrics struct {
	Metric  string `json:"metric"`
	GroupBy string `json:"group_by"`
	// Period es nil en la metrica registered, que no depende del periodo.
	Period       *Period `json:"period"`
	MinGroupSize int     `json:"min_group_size"`
	// RoundedTo es el multiplo al que se redondean hacia abajo todas las cifras.
	RoundedTo int              `json:"rounded_to"`
	Total     int64            `json:"total"`
	Groups    []ResidenceGroup `json:"groups"`
	// Unknown son las cuentas sin residencia registrada.
	Unknown    int64            `json:"unknown"`
	Suppressed SuppressedGroups `json:"suppressed"`
}

// MetricsRepository consulta la actividad y la residencia de las cuentas de usuarios.
type MetricsRepository interface {
	ActiveUsers(ctx context.Context, period Period) (int64, error)
	NewUsers(ctx context.Context, period Period) (int64, error)
	RegisteredUsers(ctx context.Context) (int64, error)
	UserSeries(ctx context.Context, granularity string, period Period) ([]UserPoint, error)

	// ByResidence cuenta los usuarios por pais o estado. Los de residencia desconocida
	// llegan con Code vacio. period se ignora en la metrica registered.
	ByResidence(ctx context.Context, metric, groupBy string, period Period) ([]ResidenceGroup, error)
}

// MetricsService consulta las metricas de usuarios. La capa HTTP exige que el actor sea
// administrador (CU-37).
type MetricsService struct {
	repo         MetricsRepository
	location     *time.Location
	minGroupSize int
	now          func() time.Time
}

// NewMetricsService crea el servicio. minGroupSize menor que 1 usa DefaultMinGroupSize.
func NewMetricsService(
	repo MetricsRepository,
	minGroupSize int,
) (*MetricsService, error) {

	location, err := time.LoadLocation(MetricsTimeZone)
	if err != nil {
		return nil, fmt.Errorf("load metrics time zone: %w", err)
	}

	if minGroupSize < 1 {
		minGroupSize = DefaultMinGroupSize
	}

	return &MetricsService{
		repo:         repo,
		location:     location,
		minGroupSize: minGroupSize,
		now:          time.Now,
	}, nil
}

// ResolvePeriod interpreta from y to (AAAA-MM-DD, ambos incluidos). Sin from, el periodo
// abarca los DefaultMetricsPeriodDays dias que terminan en to; sin to, termina hoy.
func (s *MetricsService) ResolvePeriod(
	from string,
	to string,
) (Period, error) {

	if to == "" {
		to = s.now().In(s.location).Format(metricsDateLayout)
	}

	end, err := time.ParseInLocation(metricsDateLayout, to, s.location)
	if err != nil {
		return Period{}, fmt.Errorf("%w: to must be a date (YYYY-MM-DD)", ErrInvalidInput)
	}

	start := end.AddDate(0, 0, -(DefaultMetricsPeriodDays - 1))

	if from != "" {
		start, err = time.ParseInLocation(metricsDateLayout, from, s.location)
		if err != nil {
			return Period{}, fmt.Errorf("%w: from must be a date (YYYY-MM-DD)", ErrInvalidInput)
		}
	}

	if start.After(end) {
		return Period{}, fmt.Errorf("%w: from must not be after to", ErrInvalidInput)
	}

	period := Period{From: start, To: end}

	if period.Days() > MaxMetricsPeriodDays {
		return Period{}, fmt.Errorf("%w: the period cannot exceed 366 days", ErrInvalidInput)
	}

	return period, nil
}

// Users devuelve los usuarios activos, nuevos y registrados, con su serie.
func (s *MetricsService) Users(
	ctx context.Context,
	period Period,
	granularity string,
) (*UserMetrics, error) {

	if granularity == "" {
		granularity = GranularityDay
	}

	switch granularity {
	case GranularityDay, GranularityWeek, GranularityMonth:
	default:
		return nil, fmt.Errorf("%w: granularity must be day, week or month", ErrInvalidInput)
	}

	previous := period.Previous()

	out := UserMetrics{
		Period:         period,
		PreviousPeriod: previous,
		Granularity:    granularity,
	}

	var err error

	if out.Active.Total, err = s.repo.ActiveUsers(ctx, period); err != nil {
		return nil, fmt.Errorf("count active users: %w", err)
	}

	if out.Active.Previous, err = s.repo.ActiveUsers(ctx, previous); err != nil {
		return nil, fmt.Errorf("count active users: %w", err)
	}

	if out.New.Total, err = s.repo.NewUsers(ctx, period); err != nil {
		return nil, fmt.Errorf("count new users: %w", err)
	}

	if out.New.Previous, err = s.repo.NewUsers(ctx, previous); err != nil {
		return nil, fmt.Errorf("count new users: %w", err)
	}

	if out.Registered, err = s.repo.RegisteredUsers(ctx); err != nil {
		return nil, fmt.Errorf("count registered users: %w", err)
	}

	if out.Series, err = s.repo.UserSeries(ctx, granularity, period); err != nil {
		return nil, fmt.Errorf("user series: %w", err)
	}

	if out.Series == nil {
		out.Series = []UserPoint{}
	}

	return &out, nil
}

// Residence agrupa a los usuarios por pais o por estado de residencia. Los grupos con
// menos de minGroupSize usuarios se suman en Suppressed para no exponer a nadie.
func (s *MetricsService) Residence(
	ctx context.Context,
	metric string,
	groupBy string,
	period Period,
) (*ResidenceMetrics, error) {

	if metric == "" {
		metric = ResidenceActive
	}

	switch metric {
	case ResidenceActive, ResidenceNew, ResidenceRegistered:
	default:
		return nil, fmt.Errorf("%w: metric must be active, new or registered", ErrInvalidInput)
	}

	if groupBy == "" {
		groupBy = GroupByCountry
	}

	switch groupBy {
	case GroupByCountry, GroupByState:
	default:
		return nil, fmt.Errorf("%w: group_by must be country or state", ErrInvalidInput)
	}

	groups, err := s.repo.ByResidence(ctx, metric, groupBy, period)
	if err != nil {
		return nil, fmt.Errorf("count users by residence: %w", err)
	}

	out := ResidenceMetrics{
		Metric:       metric,
		GroupBy:      groupBy,
		MinGroupSize: s.minGroupSize,
		Groups:       []ResidenceGroup{},
	}

	if metric != ResidenceRegistered {
		out.Period = &period
	}

	for _, group := range groups {
		out.Total += group.Count

		switch {
		case group.Code == "":
			out.Unknown += group.Count
		case group.Count < int64(s.minGroupSize):
			out.Suppressed.Groups++
			out.Suppressed.Count += group.Count
		default:
			group.Count = roundDown(group.Count, s.minGroupSize)
			out.Groups = append(out.Groups, group)
		}
	}

	// Las cifras se redondean hacia abajo a multiplos del tamano minimo de grupo para que
	// comparar dos periodos o dos consultas seguidas no aisle a una persona (ataque por
	// diferencia, COM-RN-47): una cuenta nueva solo se nota cuando completa otro bloque.
	out.RoundedTo = s.minGroupSize
	out.Total = roundDown(out.Total, s.minGroupSize)
	out.Unknown = roundDown(out.Unknown, s.minGroupSize)
	out.Suppressed.Count = roundDown(out.Suppressed.Count, s.minGroupSize)

	return &out, nil
}

// roundDown redondea n hacia abajo al multiplo de step mas cercano.
func roundDown(n int64, step int) int64 {
	if step <= 1 {
		return n
	}

	return n - n%int64(step)
}
