// Package templates contains the reviewed AWS inputs shipped with Miso.
package templates

import _ "embed"

// Foundation is the create-only VPC template. Callers must specify both parameters.
//
//go:embed foundation.yaml
var Foundation string
