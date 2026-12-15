package email

import (
	htmltemplate "html/template"
	"strings"
	"sync/atomic"
)

// defaultMediaBaseURL es la direccion publica de los archivos multimedia cuando no se
// configura otra: la API S3 del almacenamiento de desarrollo, con el bucket por defecto.
const defaultMediaBaseURL = "http://localhost:50304/turismoapp-media"

// logoPath es la ruta del logo dentro de la direccion publica de los archivos. Es la
// misma en todos los entornos; solo cambia el dominio.
const logoPath = "/logos/Logo.svg"

var mediaBaseURL atomic.Value // string

// SetMediaBaseURL fija la direccion publica (sin barra final) desde la que los clientes
// de correo descargan las imagenes de las plantillas. Vacia = la de desarrollo.
//
// Debe ser alcanzable desde internet: Gmail y otros clientes descargan las imagenes desde
// sus propios servidores, asi que una IP privada o "localhost" no se ve en el correo.
func SetMediaBaseURL(url string) {
	url = strings.TrimRight(strings.TrimSpace(url), "/")

	if url == "" {
		url = defaultMediaBaseURL
	}

	mediaBaseURL.Store(url)
}

// logoURL es la URL del logo que usan todas las plantillas ({{logoURL}}).
func logoURL() string {
	base, _ := mediaBaseURL.Load().(string)

	if base == "" {
		base = defaultMediaBaseURL
	}

	return base + logoPath
}

// templateFuncs son las funciones disponibles en las plantillas HTML.
var templateFuncs = htmltemplate.FuncMap{
	"logoURL": logoURL,
}
