# Introduction
First, [RTFM](https://cert-manager.io/docs/configuration/acme/dns01/).

Have you read it? If you haven't go read it. Cuz I'll keep everything short.

This is a dns01 solver for [FreeDNS](https://freedns.afraid.org/).

Pull requests welcome. I'm now somewhat familiar with golang. You can also look at
other and choose the one that fits your need.

## Install
```bash
$ cd deploy
$ helm show values freedns-webhook > my-values.yaml
$ edit my-values.yaml
$ helm install -n cert-manager [INSTALLATION_NAME] freedns-webhook/ -f my-values.yaml
```

## ClusterIssuer for Let's encrypt staging
```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-staging
spec:
  acme:
    email: myemail@example.com
    server: https://acme-staging-v02.api.letsencrypt.org/directory
    privateKeySecretRef:
      name: le-staging
    solvers:
    - dns01:
        webhook:
          groupName: acme.freedns.afraid.org
          solverName: freedns-solver
          config:
            secretName: freedns-auth
```

## FreeDNS webhook settings
Normally if you haven't changed anything, the default namespace should be
`cert-manager`. It should be within the same namespace for the webhook when
you do `helm install webhook -n cert-manager`.

The webhook saves the `dns_cookie` returned by FreeDNS in its chart-managed
`<release>-freedns-webhook-auth` Secret (the exact prefix depends on the Helm
release name). It reads that Secret for each challenge and logs in only if the
cookie is absent or FreeDNS rejects it. Cleanup no longer logs out, so the
session can be reused after a pod restart. The webhook's namespaced Role can
only get and patch this one Secret. Keep `replicaCount: 1` to avoid separate
pods logging in concurrently and invalidating one another's sessions.

Helm uses `lookup` to carry the current cookie into an upgrade. Run Helm
upgrades against the live cluster; offline-rendered manifests cannot read the
existing cookie and may clear it, causing one new login on the next challenge.

Additionally, the following names can be customized
* acme.freedns.afraid.org

### UPDATE
## 2026-12-17
- Merged the latest upstream changes.
- Reuses the saved dns_cookie to reduce login attempts and avoid triggering FreeDNS's firewall.
- Default images are now pinned by SHA-256 digest.
- Due to FreeDNS's new policy. We've re-introduced the permissions to read and write the secret since
  we need to save the `dns_cookie` to reduce the number of logins. ([rbac.yaml:L43](./deploy/freedns-webhook/templates/rbac.yaml#L43))

## 2026-05-21
- Merged the latest upstream changes.
- Added `SOCKS5_PROXY` support to work around FreeDNS IP-based blocking.
- Added Helm values support for pinning container images by digest.
- Fixed the logging implementation to use cert-manager’s logging infrastructure correctly.
- Moved the default container image registry from Docker Hub to GHCR.

## 2024-10-30
- Merged from upstream, now works on 1.31 cluster

## 2024-11-02
- Webhook will now properly logs its actions
- Removed permissions to read secrets from pod for obvious reansons
  - Authentication details are now requested from Helm
  - You should remove the old secret `freedns-auth`. It is now handled by Helm.
