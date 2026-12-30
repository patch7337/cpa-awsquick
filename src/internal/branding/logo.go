package branding

import (
	_ "embed"
	"encoding/base64"
)

// DisplayName is the user-facing brand name displayed in CLIProxyAPI OAuth & provider UIs.
const DisplayName = "Amazon Quick"

//go:embed logo.png
var officialQuickLogoPNG []byte

var officialQuickLogoDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(officialQuickLogoPNG)

// LogoPNGBytes returns a copy of the official Amazon Quick 64x64 transparent PNG icon bytes.
func LogoPNGBytes() []byte {
	out := make([]byte, len(officialQuickLogoPNG))
	copy(out, officialQuickLogoPNG)
	return out
}

// LogoDataURI returns the embedded official Amazon Quick icon as a self-contained
// `data:image/png;base64,...` URI suitable for CLIProxyAPI Metadata.Logo and AuthProviderEntry.Logo.
func LogoDataURI() string {
	return officialQuickLogoDataURI
}
