# Working rules

1. **Licences first.** A source or a rule enters `dist/` only under a licence in
   `licenses.json`. Adding a licence or a source is a reviewed change with the
   reasoning in `sources.json` `note`. Never relax a check to let a rule in.
2. **Nothing about a deployment.** A contribution is the signature, its family,
   why, its public https references, and how it was confirmed. `scripts/checks.py`
   `PROVENANCE_KEYS` is the whole list; never widen it to a host, path, address,
   project or person.
3. **Never execute a pull request.** The contributions workflow runs the base
   branch's scripts on the pull request's files as data. Never check out the
   pull request's head in a `pull_request_target` job.
4. **Generated files are generated.** `dist/` and `rules.lock.json` come from
   `scripts/build.py`; never edit them by hand. `sources.json` `commit` moves
   only through `scripts/sync_upstream.py`.
5. **Mirror Tueri Core.** `scripts/checks.py` mirrors Tueri Core's
   `backend/app/threat_signatures.py` (identity, normalisation, the checks) and
   `license_id` mirrors `agent-go/internal/avdefs/feeds.go` `LicenseID`. Change
   both together.
6. **integration, then main.** Every change goes to `integration`; `main` is
   moved by CI from integration only.
