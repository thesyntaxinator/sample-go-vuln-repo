# Sample Go Vulnerable Application

This is a sample Go project intentionally containing dependencies with known SCA (Software Composition Analysis) vulnerabilities for testing purposes.

## Known Vulnerable Dependencies

| Package | Version | Vulnerability |
|---------|---------|---------------|
| `github.com/dgrijalva/jwt-go` | v3.2.0 | CVE-2020-26160 - Allows attackers to bypass signature validation |
| `golang.org/x/crypto` | v0.0.0-20200622213623 | Multiple CVEs - Outdated crypto package |
| `golang.org/x/text` | v0.3.0 | CVE-2020-14040 - Infinite loop in UTF-16 decoder |
| `gopkg.in/yaml.v2` | v2.2.2 | CVE-2019-11254 - Excessive memory consumption |
| `github.com/gin-gonic/gin` | v1.6.3 | Outdated version with potential issues |

## Usage

```bash
# Initialize dependencies
go mod tidy

# Run the application
go run main.go

# Check for vulnerabilities using govulncheck
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```

## Endpoints

- `GET /` - Welcome message
- `POST /login` - Login endpoint (accepts JSON with username, password, role)
- `GET /protected` - Protected endpoint (requires Authorization header)
- `POST /parse-yaml` - Parse YAML configuration

## ⚠️ Warning

**DO NOT use this in production!** This application is intentionally vulnerable for testing SCA tools.
