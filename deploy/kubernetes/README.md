# Kubernetes

The same deployment as `examples/self-hosted-deployment/`, for a cluster.

| File | What |
|---|---|
| `00-namespace.yaml` | `sawabona`, with the **restricted** Pod Security Standard enforced |
| `10-postgres.yaml` | PostgreSQL (StatefulSet); `sawabona` owns the schema |
| `15-redis.yaml` | Redis, what the API replicas share: rate-limit counters and pending challenges, in memory only |
| `20-db-setup-job.yaml` | `sawabona db migrate` as the owner, then `scripts/sql/01_app_role.sql` |
| `30-api.yaml` | the API as `sawabona_app` (rows only), **two replicas** — any number works |
| `40-edge.yaml` | Caddy: TLS (ACME), the `X-Edge-Auth` / `CF-Connecting-IP` headers, requests spread over every API pod |
| `50-network-policies.yaml` | deny everything, then allow only edge→api→postgres/redis and the setup job |

Every pod runs as a non-root user, read-only root filesystem, no capability,
no privilege escalation, seccomp `RuntimeDefault`, no service-account token.

**Every secret is a file**, mounted only in the pods that use it; none is an
environment variable, which `kubectl describe pod` and every child process
could read. The engine reads `SAWABONA_<NAME>_FILE` as the file that holds
`SAWABONA_<NAME>`. The owner credentials reach `postgres` and the setup job
only; the edge gets the edge secret only; Redis gets its password only.

**Replicas.** The API pods share their rate limit and their pending
geometric-proof challenges through Redis: a challenge issued by one pod is
answered on any other, and N pods allow the configured rate, not N times it.
Change `replicas` in `30-api.yaml` and nothing else. If Redis stops, each pod
enforces the limit on its own until it is back.

**Network policies need a CNI that enforces them** (Calico, Cilium, and
kind's own kindnet do; some managed defaults do not). Without one they are
accepted and ignored.

## Install

The image is built from the repository's `Dockerfile` and pushed to a registry
the cluster can pull from; change `image: sawabona:self-hosted` in
`20-db-setup-job.yaml` and `30-api.yaml` to that reference.

Each password is drawn once and every URL that carries it is written from that
value, so a URL and the server it opens cannot disagree:

```bash
kubectl apply -f deploy/kubernetes/00-namespace.yaml

owner=$(openssl rand -hex 16) app=$(openssl rand -hex 16) redis=$(openssl rand -hex 32)
kubectl -n sawabona create secret generic sawabona-db-owner \
  --from-literal=password="$owner" \
  --from-literal=database-url="postgresql://sawabona:$owner@postgres:5432/sawabona"
kubectl -n sawabona create secret generic sawabona-app \
  --from-literal=db-password="$app" \
  --from-literal=database-url="postgresql://sawabona_app:$app@postgres:5432/sawabona" \
  --from-literal=encryption-key="$(openssl rand -base64 32)" \
  --from-literal=admin-api-key="$(openssl rand -hex 32)" \
  --from-literal=jwt-secret="$(openssl rand -hex 48)" \
  --from-literal=edge-secret="$(openssl rand -hex 32)"
kubectl -n sawabona create secret generic sawabona-redis \
  --from-literal=password="$redis" \
  --from-literal=url="redis://:$redis@redis:6379"
unset owner app redis
kubectl -n sawabona create configmap sawabona-sql --from-file=scripts/sql/01_app_role.sql
kubectl -n sawabona create configmap sawabona-domain --from-literal=SAWABONA_DOMAIN=license.example.com

kubectl apply -f deploy/kubernetes/50-network-policies.yaml \
  -f deploy/kubernetes/10-postgres.yaml -f deploy/kubernetes/15-redis.yaml
kubectl -n sawabona rollout status statefulset/postgres deployment/redis
kubectl apply -f deploy/kubernetes/20-db-setup-job.yaml
kubectl -n sawabona wait --for=condition=complete job/sawabona-db-setup --timeout=5m
kubectl apply -f deploy/kubernetes/30-api.yaml -f deploy/kubernetes/40-edge.yaml
kubectl -n sawabona rollout status deployment/sawabona-api deployment/sawabona-edge
```

Point the domain at the `sawabona-edge` Service (a `LoadBalancer` in
production: change `type: NodePort`), and Caddy obtains the certificate.

## Upgrade

Push the new image, then run the setup job again before the API. The API
rolls one pod at a time, a new one ready before an old one stops:

```bash
kubectl -n sawabona delete job sawabona-db-setup --ignore-not-found
kubectl apply -f deploy/kubernetes/20-db-setup-job.yaml
kubectl -n sawabona wait --for=condition=complete job/sawabona-db-setup --timeout=5m
kubectl -n sawabona rollout restart deployment/sawabona-api
```
