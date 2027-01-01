# Send SBOM to Unpatched

Lists the packages in your container image and sends that list (an SBOM) to [Unpatched](https://unpatched.app), which shows their vulnerabilities and support dates. The scan runs on your own runner with [Syft](https://github.com/anchore/syft). Your image and source code stay there; only the SBOM is sent.

## Use

1. In Unpatched, open your application and create an API token.
2. Save it in your repository as the secret `UNPATCHED_TOKEN`.
3. Add this step after your deployment, so Unpatched shows what is live:

```yaml
- uses: unpatched-app/sbom-publish-action@v1
  with:
    token: ${{ secrets.UNPATCHED_TOKEN }}
    image: ghcr.io/acme/backend:1.2.0
    artifact: backend-image
    track: production
    version: 1.2.0
```

For a private image, log in first, for example with `docker/login-action`.

A compiled frontend leaves no packages in the image. Check out your code and add its lockfile to include them:

```yaml
    lockfiles: |
      frontend/pnpm-lock.yaml
```

## Inputs

| Input | Meaning |
| --- | --- |
| `token` | Required. The API token of the application |
| `image` | Required. The image to scan. It is pulled when it is not on the runner yet |
| `artifact` | Required. What the application ships, such as `backend-image` |
| `track` | Required. The live line it belongs to, such as `production`. The last SBOM of a track is the current one |
| `version` | The version that is live. Default: the branch or tag |
| `commit` | The commit that is live. Default: the commit of the workflow |
| `lockfiles` | JavaScript lockfiles to include, one per line, relative to the workspace |
| `url` | The address of Unpatched. Default: `https://unpatched.app` |

The step waits until Unpatched has read the SBOM, and fails when that does not work. It does not fail because of vulnerabilities.

It needs a Linux runner with Docker, curl and jq, such as `ubuntu-latest`. Elsewhere, `send-sbom.sh` does the same without GitHub.

## License

[MIT](LICENSE)
