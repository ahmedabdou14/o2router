# Site release verification

The site is a static nginx image, separate from the gateway and dashboard. `/contact/` displays a public email address and opens the visitor's mail app. The site does not send mail or run a form backend.

## Prepare the release

From the repository root, replace these examples with the release identifier and approved public inbox supplied by the release owner. Use one bare email address with an ASCII local part and a dotted DNS domain. Unset or empty input shows an example address; whitespace-only and malformed values fail the build. Changing a runtime environment variable will not replace the address; rebuild the site.

```bash
export VERSION='v2.0.0'
export PUBLIC_CONTACT_EMAIL='ops+release@example.invalid'
docker buildx bake -f docker-bake.hcl site-test site-build
```

`site-test` checks rendered docs, offline links, and headers from the nginx image. `site-build` exports the same checked site to `.tmp/site-dist`. Inspect the rendered contact page and confirm the displayed address, copy control, and mail link all use the approved inbox and that no example-address notice remains.

Ship the complete distribution, including `LICENSE` and `notices/`. The [distribution check](scripts/verify-dist.mjs) compares the project license and font notices with their sources.

## Publish and verify

The release owner records the currently deployed image by its pullable registry reference and digest for rollback. In the same shell, replace `SITE_IMAGE` with the registry, repository, and release tag supplied by the release owner. Export the `site` runtime target explicitly to that registry:

```bash
export SITE_IMAGE='registry.example.invalid/o2router/site:v2.0.0'
docker buildx bake -f docker-bake.hcl \
  --set "site.tags=${SITE_IMAGE}" --set 'site.output=type=registry' site
docker buildx imagetools inspect "$SITE_IMAGE"
```

Record the source revision and the top-level manifest or index digest reported by `imagetools inspect`. Record both the new and previous pullable references as `registry/repository@sha256:…`; promote the new digest through the deployment platform. The gateway owner supplies a test environment, model, and scoped key for the first-request walkthrough. The inbox owner verifies delivery.

- Check `/`, `/docs/quickstart/`, `/contact/`, `/livez`, and a nonexistent URL through the deployed HTTPS origin. Confirm that the real pages return `200`, the missing page returns `404`, and responses retain the [nginx security headers and CSP](nginx.conf) through the ingress. `/livez` should return `ok` with `Cache-Control: no-store`.
- Follow [the public quickstart](src/content/docs/docs/quickstart.mdx) from a fresh client against the test gateway. Record the successful response status and model alias, without recording the key or request content.
- Have the inbox owner send a synthetic inquiry via the published mail link and confirm receipt in the monitored mailbox. Record the receipt time in UTC, not the message contents. A rendered mail link does not prove delivery.

Record which checks passed, the time in UTC, and the deployed digest. If verification fails, redeploy the last known-good digest through the same deployment platform and recheck the deployed pages, probes, and headers.
