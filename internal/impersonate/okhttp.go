package impersonate

import (
	ehttp "github.com/enetx/http"
	"github.com/enetx/surf"
	"github.com/enetx/surf/profiles"
	utls "github.com/enetx/utls"
)

// The User-Agent a native Android OkHttp client sends (OkHttp 3.12.4 on
// Android 14, app version 38527). It is the live request profile, not a
// browser User-Agent.
const okhttpUserAgent = "okhttp/3.12.4 app_type=1 platform=native_android os_ver=34 appver=38527"

// okhttpHelloSpec is the TLS 1.3 ClientHello of Android 14 OkHttp/Conscrypt,
// captured from a live request on an API 34 emulator. Keep the cipher,
// extension, group and signature-algorithm order intact: JA3/JA4 are derived
// directly from it.
func okhttpHelloSpec() utls.ClientHelloSpec {
	return utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
				utls.PKCS1WithSHA1,
			}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12, utls.VersionTLS11, utls.VersionTLS10}},
			&utls.UtlsPaddingExtension{GetPaddingLen: func(int) (int, bool) { return 476, true }},
		},
		TLSVersMin: utls.VersionTLS10,
		TLSVersMax: utls.VersionTLS13,
	}
}

var okhttpVariantSpec = okhttpHelloSpec()

// okhttpVariant describes the OkHttp HTTP/2 and TLS identity for catalogue
// hashing. It mirrors okhttpBase's wire configuration.
var okhttpVariant = profiles.Variant{
	HelloSpec: &okhttpVariantSpec,
	ConfigureH2: func(h profiles.H2Config) {
		h.InitialWindowSize(16777216)
		h.ConnectionFlow(16711681)
	},
}

func okhttpBase(b *surf.Builder) *surf.Builder {
	b = b.JA().SetHelloSpec(okhttpHelloSpec())
	b = b.HTTP2Settings().
		InitialWindowSize(16777216).
		ConnectionFlow(16711681).
		Set()
	return b.With(func(req *surf.Request) error {
		header := req.GetRequest().Header
		header[ehttp.PHeaderOrderKey] = []string{":method", ":path", ":authority", ":scheme"}
		header[ehttp.HeaderOrderKey] = []string{"accept", "accept-encoding", "user-agent"}
		return nil
	}, 1)
}

func okhttpHeaders(string) map[string]string {
	return map[string]string{
		"User-Agent":      okhttpUserAgent,
		"Accept-Encoding": "gzip",
	}
}
