# Project Plan: Apache Tomcat Password Security Audit

## Current State
- **Version**: 1.0.0
- **Tests**: 218/218 passing (100% coverage)
- **Python**: 3.10+ compatible
- **Features**: CLI audit, FastAPI HTTP API, password detection, compliance checking
- **Tomcat Versions**: 7.0, 8.0, 8.5, 9.0, 10.0, 10.1

## ECC Integration Status
- **Skills**: `tdd/` skill exists, needs expansion
- **Commands**: `commands/build-fix.md` exists
- **Agents**: Not yet created
- **Hooks**: Not yet created

## Phase 1: Skill Expansion ✓
### 1.1 Complete TDD Skill
- Expand `skills/tdd/SKILL.md` with more examples specific to this project
- Add anti-patterns and best practices related to password security audit

### 1.2 Add Security Review Skill
- Create `skills/security-review/SKILL.md`
- Focus on Tomcat password security compliance checking
- Include integration with this project's audit functions

### 1.3 Add Python Patterns Skill
- Create `skills/python-patterns/SKILL.md`
- Document Python idioms used in the project
- Cover secure coding practices for config parsing

## Phase 2: Command Enhancement
### 2.1 Add Audit Command
- Create `commands/audit.md` for the `tomcat-audit` CLI
- Document usage patterns and examples

### 2.2 Add API Command
- Create `commands/api.md` for the security scan API
- Document FastAPI integration and endpoint usage

## Phase 3: Agent Creation
### 3.1 Create Security Reviewer Agent
- Create `agents/security-reviewer.md`
- Specialize in Tomcat password security code review
- Reference this project's compliance logic

### 3.2 Create Code Quality Agent
- Create `agents/code-quality.md`
- Focus on Python code quality for security tools
- Check for common security anti-patterns

## Phase 4: Hook Integration
### 4.1 Add PreToolUse Hook
- Create `hooks/hooks.json`
- Block dangerous operations during Tomcat config edits
- Validate XML entity declarations

### 4.2 Add PostToolUse Hook
- Auto-format Python files after editing
- Validate parsed XML structures
- Log audit results

## Phase 5: Test & Coverage
### 5.1 Add Integration Tests
- Add API endpoint integration tests
- Add end-to-end audit flow tests

### 5.2 Add E2E Tests
- Test complete Tomcat configuration audit flows
- Test CLI integration
- Test API integration with various Tomcat versions

### 5.3 Achieve 100% Branch Coverage
- Current: 80%+ required, verify branch coverage
- Add tests for edge cases in password detection
- Add tests for unknown Tomcat versions

## Priority & Timeline
| Phase | Tasks | Estimated Effort |
|-------|-------|-----------------|
| 1 | Skill expansion (tdd, security-review, python-patterns) | 2 days |
| 2 | Command enhancements (audit, api) | 1 day |
| 3 | Agent creation (security-reviewer, code-quality) | 2 days |
| 4 | Hook integration | 1 day |
| 5 | Test & coverage improvements | 3 days |

## Success Metrics
- [ ] All 218 existing tests pass (verified ✓)
- [ ] New skills follow ECC template format
- [ ] New commands documented with usage examples
- [ ] New agents follow ECC agent template
- [ ] Hooks are specific and non-broad matching
- [ ] 100% of new code has unit tests
- [ ] Branch coverage >= 80%