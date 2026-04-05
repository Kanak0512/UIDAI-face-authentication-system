## Summary
- What changed?
- Why was this needed?

## Checklist
- [ ] CI is passing (`Python CI / test`)
- [ ] No breaking change to auth pipeline
- [ ] Security-sensitive changes reviewed
- [ ] Tests added/updated for new behavior
- [ ] Documentation updated (if needed)

## Validation
- [ ] Aadhaar -> CAPTCHA -> key -> model -> liveness -> face match flow manually verified
- [ ] Error paths verified (invalid captcha/passkey/session expiry)
