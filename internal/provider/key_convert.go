package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	ephemSchema "github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type KeyConvertModel struct {
	KeyType         types.String `tfsdk:"key_type"`
	PrivateKeyB64   types.String `tfsdk:"private_key_base64"`
	PublicKeyB64    types.String `tfsdk:"public_key_base64"`
	SymmetricKeyB64 types.String `tfsdk:"key_base64"`
	OutputFormat    types.String `tfsdk:"output_format"`

	PrivateKey types.String `tfsdk:"private_key"`
	PublicKey  types.String `tfsdk:"public_key"`
	Key        types.String `tfsdk:"key"`
}

type KeyConvertEphemeralResource struct{}

func (r *KeyConvertEphemeralResource) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_key_convert"
}

func (r *KeyConvertEphemeralResource) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = ephemSchema.Schema{
		Attributes: map[string]ephemSchema.Attribute{
			"key_type": ephemSchema.StringAttribute{
				Required: true,
				Description: "Vault Transit key type, for example rsa-3072, ecdsa-p256, ed25519, aes256-gcm96, or chacha20-poly1305.",
			},
			"private_key_base64": ephemSchema.StringAttribute{
				Optional: true, Sensitive: true,
				Description: "Base64-encoded Vault-exported asymmetric private key bytes.",
			},
			"public_key_base64": ephemSchema.StringAttribute{
				Optional: true, Sensitive: true,
				Description: "Base64-encoded Vault-exported asymmetric public key bytes.",
			},
			"key_base64": ephemSchema.StringAttribute{
				Optional: true, Sensitive: true,
				Description: "Base64-encoded Vault-exported symmetric key bytes.",
			},
			"output_format": ephemSchema.StringAttribute{
				Required: true,
				Description: "Output encoding: pem, base64, or hex. For symmetric keys PEM is not applicable.",
			},
			"private_key": ephemSchema.StringAttribute{Computed: true, Sensitive: true},
			"public_key":  ephemSchema.StringAttribute{Computed: true, Sensitive: true},
			"key":         ephemSchema.StringAttribute{Computed: true, Sensitive: true},
		},
	}
}

func (r *KeyConvertEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data KeyConvertModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	kt := strings.ToLower(data.KeyType.ValueString())
	format := strings.ToLower(data.OutputFormat.ValueString())
	if format != "pem" && format != "base64" && format != "hex" {
		resp.Diagnostics.AddError("Invalid output_format", "output_format must be one of: pem, base64, hex.")
		return
	}

	isSymmetric := isSymmetricType(kt)
	if isSymmetric {
		if data.SymmetricKeyB64.IsNull() || data.SymmetricKeyB64.IsUnknown() ||
			!data.PrivateKeyB64.IsNull() || !data.PublicKeyB64.IsNull() {
			resp.Diagnostics.AddError("Invalid key input", "Symmetric keys require key_base64 and must not set private_key_base64 or public_key_base64.")
			return
		}
		raw, err := base64.StdEncoding.DecodeString(data.SymmetricKeyB64.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Invalid key_base64", "key_base64 is not valid standard Base64.")
			return
		}
		if err := validateSymmetricLength(kt, raw); err != nil {
			resp.Diagnostics.AddError("Invalid symmetric key", err.Error())
			return
		}
		encoded, err := encode(raw, format, "")
		if err != nil {
			resp.Diagnostics.AddError("Encoding failed", err.Error())
			return
		}
		data.Key = types.StringValue(encoded)
		data.PrivateKey = types.StringNull()
		data.PublicKey = types.StringNull()
	} else {
		if data.PrivateKeyB64.IsNull() || data.PublicKeyB64.IsNull() || !data.SymmetricKeyB64.IsNull() {
			resp.Diagnostics.AddError("Invalid key input", "Asymmetric keys require private_key_base64 and public_key_base64 and must not set key_base64.")
			return
		}
		privDER, err := base64.StdEncoding.DecodeString(data.PrivateKeyB64.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Invalid private_key_base64", "private_key_base64 is not valid standard Base64.")
			return
		}
		pubDER, err := base64.StdEncoding.DecodeString(data.PublicKeyB64.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Invalid public_key_base64", "public_key_base64 is not valid standard Base64.")
			return
		}
		priv, pub, err := parseAndValidateAsymmetric(kt, privDER, pubDER)
		if err != nil {
			resp.Diagnostics.AddError("Key conversion/validation failed", err.Error())
			return
		}
		privOut, pubOut, err := encodePair(priv, pub, format)
		if err != nil {
			resp.Diagnostics.AddError("Encoding failed", err.Error())
			return
		}
		data.PrivateKey = types.StringValue(privOut)
		data.PublicKey = types.StringValue(pubOut)
		data.Key = types.StringNull()
	}

	resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
}

func isSymmetricType(t string) bool {
	switch t {
	case "aes128-gcm96", "aes256-gcm96", "aes128-cbc", "aes256-cbc",
		"aes128-cmac", "aes192-cmac", "aes256-cmac", "chacha20-poly1305", "hmac":
		return true
	default:
		return false
	}
}

func validateSymmetricLength(t string, key []byte) error {
	expected := 0
	switch t {
	case "aes128-gcm96", "aes128-cbc", "aes128-cmac":
		expected = 16
	case "aes192-cmac":
		expected = 24
	case "aes256-gcm96", "aes256-cbc", "aes256-cmac", "chacha20-poly1305":
		expected = 32
	case "hmac":
		if len(key) == 0 { return fmt.Errorf("HMAC key must not be empty") }
		return nil
	default:
		return fmt.Errorf("unsupported symmetric key type %q", t)
	}
	if len(key) != expected {
		return fmt.Errorf("%s requires %d bytes, got %d", t, expected, len(key))
	}
	return nil
}

func parseAndValidateAsymmetric(kt string, privDER, pubDER []byte) (any, any, error) {
	var priv any
	var pub any
	var err error

	// Vault exports are Base64-wrapped DER. Ed25519 exports may also be raw seed/private bytes.
	if kt == "ed25519" && (len(privDER) == ed25519.SeedSize || len(privDER) == ed25519.PrivateKeySize) {
		seed := privDER
		if len(seed) == ed25519.PrivateKeySize { seed = seed[:ed25519.SeedSize] }
		priv = ed25519.NewKeyFromSeed(seed)
	} else {
		priv, err = x509.ParsePKCS8PrivateKey(privDER)
		if err != nil {
			switch kt {
			case "rsa-2048", "rsa-3072", "rsa-4096":
				priv, err = x509.ParsePKCS1PrivateKey(privDER)
			case "ecdsa-p256", "ecdsa-p384", "ecdsa-p521":
				priv, err = x509.ParseECPrivateKey(privDER)
			}
		}
		if err != nil { return nil, nil, fmt.Errorf("cannot parse private key DER: %w", err) }
	}

	if kt == "ed25519" && len(pubDER) == ed25519.PublicKeySize {
		pub = ed25519.PublicKey(pubDER)
	} else {
		pub, err = x509.ParsePKIXPublicKey(pubDER)
		if err != nil {
			if kt == "rsa-2048" || kt == "rsa-3072" || kt == "rsa-4096" {
				pub, err = x509.ParsePKCS1PublicKey(pubDER)
			}
		}
		if err != nil { return nil, nil, fmt.Errorf("cannot parse public key DER: %w", err) }
	}

	var derived any
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		if err := k.Validate(); err != nil { return nil, nil, fmt.Errorf("invalid RSA private key: %w", err) }
		derived = &k.PublicKey
	case *ecdsa.PrivateKey:
		if !k.Curve.IsOnCurve(k.X, k.Y) { return nil, nil, fmt.Errorf("invalid ECDSA private key point") }
		derived = &k.PublicKey
	case ed25519.PrivateKey:
		derived = k.Public().(ed25519.PublicKey)
	default:
		return nil, nil, fmt.Errorf("unsupported private key algorithm %T for %q", priv, kt)
	}
	if !samePublic(derived, pub) { return nil, nil, fmt.Errorf("private and public keys do not match") }

	switch kt {
	case "rsa-2048", "rsa-3072", "rsa-4096":
		k, ok := priv.(*rsa.PrivateKey); if !ok { return nil,nil,fmt.Errorf("expected RSA private key") }
		bits := k.N.BitLen()
		want := map[string]int{"rsa-2048":2048,"rsa-3072":3072,"rsa-4096":4096}[kt]
		if bits != want { return nil,nil,fmt.Errorf("expected RSA-%d, got RSA-%d", want, bits) }
	case "ecdsa-p256", "ecdsa-p384", "ecdsa-p521":
		k, ok := priv.(*ecdsa.PrivateKey); if !ok { return nil,nil,fmt.Errorf("expected ECDSA private key") }
		curve := map[string]string{"ecdsa-p256":"P-256","ecdsa-p384":"P-384","ecdsa-p521":"P-521"}[kt]
		if k.Curve.Params().Name != curve { return nil,nil,fmt.Errorf("expected %s, got %s", curve, k.Curve.Params().Name) }
	case "ed25519":
		if _, ok := priv.(ed25519.PrivateKey); !ok { return nil,nil,fmt.Errorf("expected Ed25519 private key") }
	default:
		return nil,nil,fmt.Errorf("unsupported asymmetric key type %q", kt)
	}
	return priv, pub, nil
}

func samePublic(a, b any) bool {
	ader, err := x509.MarshalPKIXPublicKey(a); if err != nil { return false }
	bder, err := x509.MarshalPKIXPublicKey(b); if err != nil { return false }
	return string(ader) == string(bder)
}

func encodePair(priv, pub any, format string) (string, string, error) {
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil { return "", "", err }
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil { return "", "", err }
	if format == "pem" {
		return string(pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY", Bytes:privDER})),
			string(pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY", Bytes:pubDER})), nil
	}
	privEnc, err1 := encode(privDER, format, "")
	if err1 != nil {
		return "", "", err1
	}
	pubEnc, err2 := encode(pubDER, format, "")
	if err2 != nil {
		return "", "", err2
	}
	return privEnc, pubEnc, nil
}

func encode(raw []byte, format, _ string) (string, error) {
	switch format {
	case "base64": return base64.StdEncoding.EncodeToString(raw), nil
	case "hex": return hex.EncodeToString(raw), nil
	case "pem": return "", fmt.Errorf("PEM is only valid for asymmetric keys")
	default: return "", fmt.Errorf("unsupported output format %q", format)
	}
}

// Keep this compile-time reference useful when adding custom diagnostics/validators.
var _ diag.Diagnostics
