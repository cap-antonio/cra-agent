# `cra-agent dast`

A non-destructive scan of a running deployment with
[nuclei](https://github.com/projectdiscovery/nuclei): misconfiguration, exposed files and panels,
TLS, security headers and version disclosure. CRA Annex I, Part II, point 3 asks for effective and
regular tests of the product's security; this is one of them, not proof of compliance.

```bash
docker run --rm cra-agent:dev dast --target https://staging.example.com/
```

**Scan only what you are allowed to test** — your own staging or test deployment. Do not point
it at production unless you accept the load, nor at anyone else's service.

## What runs

- Templates: [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (MIT) at a
  pinned tag, checked against its commit when the image is built (`Dockerfile`); only the `http`
  and `ssl` protocols. Nothing is downloaded at scan time.
- Included tags: `misconfig`, `exposure`, `ssl`, `tech`, `headers`. Excluded even when a template
  also has an included tag: `intrusive`, `dos`, `fuzz`, `fuzzing`, `brute-force`, `bruteforce`,
  `default-login`, `rce`, `sqli`, `xss`, `oast`. Nothing logs in, writes or deletes.
- Only the target is contacted: no out-of-band (interactsh) servers, redirects are not
  followed, no update checks. At most `--rate-limit` requests per second (default 50),
  10 in parallel, 10 seconds timeout, one retry.

A target that does not answer fails the command: nothing was tested, so nothing is uploaded.

## What leaves the runner

nuclei's own SARIF loses the path of a match and puts the host into rule descriptions, so the
agent builds the report from nuclei's JSON lines and keeps per match only:

- the template id (with the matcher, for templates such as missing headers that report several),
  its name, tags and severity;
- the path that matched, without scheme, host, port, query or fragment (`/.env`, `/`);
- a hash fingerprint of template and path.

Requests, responses, extracted values (an exposed `.env` file's contents), the host, its address
and the curl command stay in the local report, which is removed after an upload. The same
allowlist as `sast` (`src/cra_agent/sarif.py`) then applies, and the report is uploaded with
`scan_kind: dast` ([ingest-api-v1.md](ingest-api-v1.md)).

## Suppressions

The same file as `sast`, `.cra-agent/suppressions.yml` in the working directory: a rule (glob)
and a path (glob of the URL path), always with a justification.

```yaml
suppressions:
  - rule: http-missing-security-headers:*
    path: /
    justification: The proxy in front of staging sets these headers in production.
```

| Option | Environment | Default |
| --- | --- | --- |
| `--target` | `CRA_DAST_TARGET` | Required: an `http` or `https` URL without credentials |
| `--rate-limit` | `CRA_DAST_RATE_LIMIT` | 50 requests per second |
| `--suppressions` | `CRA_SUPPRESSIONS` | `.cra-agent/suppressions.yml` |
| `--release-version`, `--output-dir`, `--api-url`, `--api-token` | as for `sast` | |
