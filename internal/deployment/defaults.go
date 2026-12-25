// Package deployment defines the build-time contract shared by the controller
// and guest. Set these values from reviewed infrastructure inventory before
// building either executable. Never source them from an enrollment request.
package deployment

const (
	Account        = "123456789012"
	Region         = "us-east-2"
	TagPrefix      = "Miso"
	Domain         = "example.org"
	PrimaryNetwork = "10.90.40"
	TeamNetwork    = "10.90.41"
	PrimaryHost    = "miso-controller"
	TeamHost       = "miso-team"
	TeamSeats      = 20
	PilotHost      = "miso-pilot"
	PilotLogin     = "pilot@example.org"
	ControllerName = "miso-controller"
	GuestName      = "miso-guest"
	JobPrefix      = "miso-job"
	OTLPEnv        = "MISO_OTLP_CONFIG_FILE"
	OTLPService    = "miso"
	OTLPScope      = "miso.controller"
)
