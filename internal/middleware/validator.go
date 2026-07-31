package middleware

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/go-playground/validator/v10"
	"github.com/labstack/echo/v4"

	"security-hub/internal/apierr"
	"security-hub/internal/models"
)

// Validator wires go-playground/validator into Echo (CLAUDE.md 3).
//
// Validation failures come back through the CLAUDE.md 10 envelope with a per-field breakdown,
// rather than validator's default message, which quotes the offending value. Echoing a rejected
// value back is how a password or a token ends up in a response body and then in a log
// (CLAUDE.md 13.14).
type Validator struct {
	validate *validator.Validate
}

var usernameRe = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

func NewValidator() (*Validator, error) {
	v := validator.New(validator.WithRequiredStructEnabled())

	// username: CLAUDE.md 6.1's rule, enforced identically here and in the service layer. The
	// service check is the authority; this one exists to produce a useful field error.
	if err := v.RegisterValidation("username", func(fl validator.FieldLevel) bool {
		return usernameRe.MatchString(strings.ToLower(fl.Field().String()))
	}); err != nil {
		return nil, err
	}

	// macaddr accepts any spelling models.NormalizeMAC accepts, so the API contract matches what
	// the storage layer will actually take.
	if err := v.RegisterValidation("macaddr", func(fl validator.FieldLevel) bool {
		_, err := models.NormalizeMAC(fl.Field().String())
		return err == nil
	}); err != nil {
		return nil, err
	}

	if err := v.RegisterValidation("cidr", func(fl validator.FieldLevel) bool {
		_, _, err := net.ParseCIDR(fl.Field().String())
		return err == nil
	}); err != nil {
		return nil, err
	}

	return &Validator{validate: v}, nil
}

// Validate implements echo.Validator.
func (v *Validator) Validate(i any) error {
	if err := v.validate.Struct(i); err != nil {
		var invalid *validator.InvalidValidationError
		if errors.As(err, &invalid) {
			return apierr.Internal(err)
		}

		var validationErrs validator.ValidationErrors
		if errors.As(err, &validationErrs) {
			fields := make(map[string]string, len(validationErrs))
			for _, fe := range validationErrs {
				fields[fieldName(fe)] = describe(fe)
			}
			return apierr.BadRequest(apierr.CodeValidationFailed,
				"The request body failed validation.").WithFields(fields)
		}
		return apierr.Internal(err)
	}
	return nil
}

// fieldName prefers the json tag so the error names the field as the client sent it, not as Go
// spells it.
func fieldName(fe validator.FieldError) string {
	name := fe.Field()
	return strings.ToLower(name[:1]) + name[1:]
}

// describe renders a constraint as a sentence. The failing *value* is deliberately never included:
// these messages are returned to the client and logged, and a validation error on a password field
// would otherwise carry the password.
func describe(fe validator.FieldError) string {
	switch fe.Tag() {
	case "required":
		return "This field is required."
	case "username":
		return "Must be 3-32 characters of a-z, 0-9, dot, underscore or hyphen."
	case "macaddr":
		return "Must be a valid MAC address."
	case "cidr":
		return "Must be a valid CIDR block."
	case "email":
		return "Must be a valid email address."
	case "min":
		return fmt.Sprintf("Must be at least %s.", fe.Param())
	case "max":
		return fmt.Sprintf("Must be at most %s.", fe.Param())
	case "gte":
		return fmt.Sprintf("Must be greater than or equal to %s.", fe.Param())
	case "lte":
		return fmt.Sprintf("Must be less than or equal to %s.", fe.Param())
	case "oneof":
		return fmt.Sprintf("Must be one of: %s.", strings.ReplaceAll(fe.Param(), " ", ", "))
	case "ip":
		return "Must be a valid IP address."
	default:
		return "This value is not valid."
	}
}

// Bind parses and validates a request body in one step.
//
// Echo's bind error is replaced rather than wrapped: it can quote the raw body, which on the login
// or bootstrap endpoint means quoting a password back to the caller.
func Bind(c echo.Context, target any) error {
	if err := c.Bind(target); err != nil {
		return apierr.BadRequest(apierr.CodeInvalidRequest,
			"The request body could not be parsed.")
	}
	if err := c.Validate(target); err != nil {
		return err
	}
	return nil
}
