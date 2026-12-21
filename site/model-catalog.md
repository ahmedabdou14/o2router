# Prepare the public model catalog

The stock site has no install inventory. Do not copy the legacy model list or infer availability from an engine-wide price sheet. For a scoped release, use the effective operator datasheet for that gateway revision and a release-owner selection of publicly visible, tested aliases and paths. Keep both inputs outside `site/`; neither belongs in the build context.

The selection below is an example of the shape, not a supported model. `entry` names the exact key in the datasheet JSON object. The other fields are public. Use the install's public label, not a private host or tenant identifier. `lifecycle` describes any confirmed retirement date or replacement alias. For a routing alias, approve capabilities and limits that hold across its configured targets or omit it.

```json
{
  "install": "Example evaluation install",
  "release": "example-release",
  "models": [{
    "entry": "provider/model-revision",
    "alias": "chat-example",
    "paths": ["/v1/chat/completions"],
    "lifecycle": "Evaluation only"
  }]
}
```

From the repository root with the site dependencies installed (`task site:install`):

```bash
mkdir -p .tmp
node site/scripts/model-catalog.mjs "$DATASHEET_FILE" "$SELECTION_FILE" \
  > .tmp/public-models.json &&
  mv .tmp/public-models.json site/src/data/model-catalog.json
docker buildx bake site-test site-build site
```

The generator joins only selected rows, copies known token limits and positive capability flags, and never copies prices or internal model IDs. Review the projected JSON and `/docs/guides/model-catalog/` in the checked export before publication. Keep the approved selection and datasheet revision with the release record. Regenerate on changes to the serving configuration and restore the corresponding site digest on rollback. A successful build does not verify that production serves those aliases.
