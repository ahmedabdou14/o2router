# Local Presidio analyzer

The `presidio` profile is off by default, including under `task dev`. It uses Presidio's bundled English spaCy model to find names and locations. O2 Router still handles pattern-based entities in process. There is no Arabic name or location model in this profile.

From the repository root, start just the analyzer in a separate Compose project:

```sh
docker compose -p o2router-presidio --profile presidio up -d --wait presidio-en
```

The analyzer has no authentication or published port. Its internal network allows it to run without internet access after the image is pulled. The [health check](compose.yaml) waits for the model to detect both entity types in a synthetic batch, using the same API as O2 Router.

To connect a local O2 Router gateway in that project, use the [gateway override](compose.gateway.yaml). It attaches O2 Router to the analyzer's network and selects the [example O2 Router config](o2router.yaml). Configure a provider as usual; this override does not start one.

```sh
O2ROUTER_PORT=127.0.0.1:18080 docker compose -p o2router-presidio -f compose.yaml -f dev/presidio/compose.gateway.yaml \
  --profile presidio up -d --build --wait o2router
```

The gateway is reachable at `http://127.0.0.1:18080` on the host.

Stop the project with `docker compose -p o2router-presidio --profile presidio down`. If you already have an O2 Router YAML config, merge the example's `plugins.pii` section into it instead of replacing it.
