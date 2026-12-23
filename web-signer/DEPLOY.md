# Deploying the web-signer and transcoder

Two images, four Cloud Run services. All of them scale to zero.

| Service                     | Image        | Work                                        | Who may call it                               |
| --------------------------- | ------------ | ------------------------------------------- | --------------------------------------------- |
| `realreel-web-signer`       | `web-signer` | Photos, shared copies, and queueing videos  | Callers with one of its two bearer secrets    |
| `realreel-web-signer-video` | `web-signer` | Queued videos                               | Cloud Tasks (IAM, internal ingress)           |
| `realreel-transcoder`       | `transcoder` | Watermarks on shared copies                 | The web-signer's service account (IAM)        |
| `realreel-transcoder-video` | `transcoder` | Clips and stills of uploaded videos         | The web-signer's service account (IAM)        |

## Settings

Copy each example and fill it in. The copies are gitignored.

- `deploy.env.example` in [`web-signer/`](./deploy.env.example) and
  [`transcoder/`](../transcoder/deploy.env.example): where each image deploys.
- `settings.yaml.example` and `settings-video.yaml.example` in both: each
  service's size, variables and secrets. What the variables mean is in
  [`src/config.ts`](./src/config.ts).

Set `NETWORK_REVOCATION=true` on both web-signer services, as on the verifier. They
then ask the camera vendor's OCSP responder about each third-party capture before
signing. Neither starts in production without an explicit `true` or `false`.

A deploy changes only the image. With `SETTINGS=1` it also applies the settings
file, which replaces the service's variables and secrets. The first deploy of a
service needs it. Ephemeral disks need `gcloud` 587 or later.

## One-time setup

All four services and the queue go in one project and region: Cloud Tasks reaches
a service with internal ingress only from its own project.

1. Enable Cloud Run, Artifact Registry, Secret Manager, Cloud Tasks, Compute
   Engine and Cloud KMS, which also has to be on in this project when the key is in
   another. Make the GHCR packages public after their first release.
2. Create three service accounts:

   | Account                          | Needs                                                                                                                                                                                                                                                       |
   | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | The web-signer's (both services) | `roles/cloudkms.signer` and `roles/cloudkms.publicKeyViewer` on the signing key, `roles/cloudtasks.enqueuer` on the queue, `roles/iam.serviceAccountUser` on the queue's account, `roles/run.invoker` on both transcoders, read access to its secrets |
   | The queue's caller               | `roles/run.invoker` on the video web-signer, nothing else                                                                                                                                                                                                   |
   | The transcoder's (both services) | Read access to the three watermark secrets, nothing else                                                                                                                                                                                                    |

3. Create the signing key in Cloud KMS (`EC_SIGN_P384_SHA384`, HSM), and allow it
   and the web-signer's account on the [CA issuer](../ca/issuer/DEPLOY.md#environment),
   which issues and renews the certificate.
4. Create the queue:

   ```sh
   gcloud tasks queues create <queue> --location <region> \
     --max-concurrent-dispatches=4 --max-attempts=5 --min-backoff=10s
   ```

5. Create the transcoder's network, which has no way out. An instance can take
   several addresses, so the range is larger than the number of instances:

   ```sh
   gcloud compute networks create transcoder-closed --subnet-mode=custom
   gcloud compute networks subnets create transcoder-closed \
     --network transcoder-closed --region <region> --range 10.80.0.0/25
   gcloud compute firewall-rules create transcoder-closed-deny-egress \
     --network transcoder-closed --direction EGRESS --action DENY \
     --rules all --destination-ranges 0.0.0.0/0
   ```

6. Store the watermark's font and images, which are in neither this repo nor the
   image, as three secrets. They are mounted as files, and the transcoder doesn't
   start without them.

## Deploy

Images are built in CI, never locally (see [`RELEASING.md`](../RELEASING.md)). The
first time, deploy in this order, because each service needs the URL of the one
before. Grant `roles/run.invoker` on a private service once it exists.

```sh
make deploy-transcoder       TAG=transcoder-v<semver> SETTINGS=1
make deploy-transcoder-video TAG=transcoder-v<semver> SETTINGS=1
make deploy-web-signer-video TAG=web-signer-v<semver> SETTINGS=1
make deploy-web-signer       TAG=web-signer-v<semver> SETTINGS=1
```

Later releases leave out `SETTINGS=1`. Deploy both services of an image together.

### Release gate

Each of these deploys first runs `scripts/check-release-vuln-gate.mjs`.
`.github/workflows/scan-images.yml` scans the published images with Trivy after
each publish and weekly, and every vulnerability with a fixed version becomes a
code scanning alert. The gate fails when an alert has been open longer than its
severity allows (30 days for CRITICAL and HIGH, 90 for MEDIUM, 180 for LOW) and
is not in the accepted-risk list, a JSON file outside this repository named by
`ACCEPTED_VULNERABILITIES` in `deploy.env`, and when the image hasn't been scanned
in the last 8 days. It needs `gh` signed in as someone
with write access, who alone can read the alerts.

The last three rows of the table are private services. Their access flags are
passed on every deploy, and then checked: the invoker check is on, ingress is as
expected, the IAM policy names only the project's own service accounts, and a call
without a token is refused. Anything else fails the command. To check them at any
time:

```sh
make check-web-signer-video check-transcoder check-transcoder-video
```

## Roll back

```sh
make rollback-web-signer-video                  # lists the revisions
make rollback-web-signer-video REV=<revision>   # sends it all traffic, then checks it
```

Each service has its own: `rollback-web-signer`, `rollback-transcoder` and
`rollback-transcoder-video`. After a rollback, traffic stays on that revision
through later deploys, until:

```sh
gcloud run services update-traffic <service> --to-latest --region <region> --project <project>
```
