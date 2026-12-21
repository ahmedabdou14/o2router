package pii

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Entity identifies a category of personal data or secret.
type Entity string

const (
	EntityPerson            Entity = "PERSON"
	EntityEmail             Entity = "EMAIL_ADDRESS"
	EntityPhone             Entity = "PHONE_NUMBER"
	EntityCreditCard        Entity = "CREDIT_CARD"
	EntityIBAN              Entity = "IBAN_CODE"
	EntityIPAddress         Entity = "IP_ADDRESS"
	EntitySSN               Entity = "SSN"
	EntityLocation          Entity = "LOCATION"
	EntityAPIKey            Entity = "API_KEY"
	EntityAWSAccessKey      Entity = "AWS_ACCESS_KEY"
	EntityJWTToken          Entity = "JWT_TOKEN"
	EntityPrivateKey        Entity = "PRIVATE_KEY"
	EntityGitHubToken       Entity = "GITHUB_TOKEN" //nolint:gosec // entity type identifier, not a credential
	EntityProviderAPIKey    Entity = "PROVIDER_API_KEY"
	EntityDatabaseURL       Entity = "DATABASE_URL"
	EntityHighEntropySecret Entity = "HIGH_ENTROPY_SECRET"
)

// DefaultRegexEntities is the zero-dependency entity set checked by RegexAnalyzer when none is configured.
var DefaultRegexEntities = []Entity{
	EntityEmail,
	EntityPhone,
	EntityCreditCard,
	EntityIBAN,
	EntityIPAddress,
	EntitySSN,
	EntityAPIKey,
	EntityAWSAccessKey,
	EntityJWTToken,
}

// defaultPresidioEntities is the entity set used with the presidio backend when
// none is configured: every local entity plus the names Presidio's NER finds.
var defaultPresidioEntities = append(slices.Clone(DefaultRegexEntities), EntityPerson, EntityLocation)

// SecretScannerEntities is the expanded zero-dependency secret-scanner entity pack.
var SecretScannerEntities = []Entity{
	EntityPrivateKey,
	EntityGitHubToken,
	EntityProviderAPIKey,
	EntityDatabaseURL,
	EntityHighEntropySecret,
}

// isLocalEntity reports whether e has an in-process detector. Local entities
// never reach Presidio, whatever the backend.
func isLocalEntity(e Entity) bool {
	return slices.Contains(DefaultRegexEntities, e) || slices.Contains(SecretScannerEntities, e)
}

// Mode controls how the PII plugin handles detected entities.
type Mode string

const (
	ModeMaskRestore Mode = "mask_restore"
	ModeBlock       Mode = "block"
)

// Span is a detected entity span in a text string, indexed by UTF-8 byte offsets.
type Span struct {
	Entity Entity
	Start  int
	End    int
	Score  float64
}

// Analyzer detects PII or secret spans in a batch of texts.
type Analyzer interface {
	Name() string
	Analyze(ctx context.Context, tenant string, texts []string, entities []Entity) ([][]Span, error)
}

var (
	// ErrUnavailable means the analyzer could not inspect the prompt (fail closed).
	ErrUnavailable = errors.New("pii: analyzer unavailable")
	// ErrNotSupported means the request type cannot be safely inspected for PII.
	ErrNotSupported = errors.New("pii: request type cannot be checked for personal data")
)

// TooLongError reports that a request exceeds the configured MaxChars inspection limit.
type TooLongError struct{ Max int }

func (e *TooLongError) Error() string {
	return fmt.Sprintf("prompt text exceeds maximum PII inspection length of %d characters", e.Max)
}

// DetectedError reports entities detected under ModeBlock without echoing raw values.
type DetectedError struct{ Entities []Entity }

func (e *DetectedError) Error() string {
	names := make([]string, len(e.Entities))
	for i, ent := range e.Entities {
		names[i] = string(ent)
	}
	return "sensitive data detected in prompt: " + strings.Join(names, ", ")
}
