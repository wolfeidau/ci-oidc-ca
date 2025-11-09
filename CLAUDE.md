## Code Style
- **Logging**: ALWAYS use `"log/slog"` for all logging operations
- Use `testify/require` for tests
- Error handling: return errors up the stack, log at top level
- Package names: lowercase, descriptive (buildkite, commands, trace, tokens)
- Use contexts for cancellation and tracing throughout

## Development Workflow
- **Build**: ALWAYS use `make build` to build the project (never use `go build` directly)
- **Testing**: ALWAYS use `make test` to run tests with race detection and coverage
- **Linting**: ALWAYS run `make lint-fix` after making code changes to auto-fix linting issues
- Before committing:
  1. Run `make lint-fix` to ensure code passes all linters
  2. Run `make test` to verify all tests pass
  3. Run `make build` to confirm the binary builds successfully
- Use `make help` to see all available targets
- The Makefile is the single source of truth for build, test, and lint operations

## Documentation Style
When creating any documentation (README files, code comments, design docs), write in the style of an Amazon engineer:
- Start with the customer problem and work backwards
- Use clear, concise, and data-driven language
- Include specific examples and concrete details
- Structure documents with clear headings and bullet points
- Focus on operational excellence, security, and scalability considerations
- Always include implementation details and edge cases
- Use the passive voice sparingly; prefer active, direct statements
- **Bullet point formatting**: Do NOT use bold for bullet point labels. Use "Label: Description" instead of "**Label**: Description"