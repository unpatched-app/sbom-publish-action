# Send SBOM to Unpatched

Lists the packages in your container image, or in a folder with your code, and sends that list (an SBOM) to [Unpatched](https://unpatched.app), which shows their vulnerabilities and support dates. The scan runs on your own runner with [Syft](https://github.com/anchore/syft). Your image and source code stay there; only the SBOM is sent.

## Use

1. In Unpatched, open your application and create an API token.
2. Save it in your repository as the secret `UNPATCHED_TOKEN`.
3. Add a step that scans your image or your folder.

### Scan an image

This finds the most: your packages, the operating system and runtimes such as PHP and Node.js. Add it after your deployment, so Unpatched shows what is live:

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

### Scan a folder

Without an image, scan the folder that has your lockfiles. This needs no Dockerfile:

```yaml
- uses: actions/checkout@v7
- uses: unpatched-app/sbom-publish-action@v1
  with:
    token: ${{ secrets.UNPATCHED_TOKEN }}
    path: .
    artifact: backend
    track: production
```

It looks in all subfolders, except `vendor`.

| You have | What it finds |
| --- | --- |
| `composer.lock` | All production packages |
| `package-lock.json` or `yarn.lock` | All production packages |
| `pnpm-lock.yaml` | All packages, also development packages |
| Only `node_modules` | Everything that is installed, also development packages. Run `npm ci` before this step |
| `pom.xml` | Only the dependencies that it names, and only versions that are written in the file |
| A built `.jar` with its dependencies inside | The packages in the jar. For Maven, run `mvn package` before this step |

Unpatched lists Maven packages, but does not check them for vulnerabilities yet.

## Inputs

| Input | Meaning |
| --- | --- |
| `token` | Required. The API token of the application |
| `image` | The image to scan. It is pulled when it is not on the runner yet |
| `path` | The folder to scan, relative to the workspace. Set either this or `image` |
| `artifact` | Required. What the application ships, such as `backend-image` or `backend` |
| `track` | Required. The live line it belongs to, such as `production`. The last SBOM of a track is the current one |
| `version` | The version that is live. Default: the branch or tag |
| `commit` | The commit that is live. Default: the commit of the workflow |
| `lockfiles` | JavaScript lockfiles to scan together with the image, one per line, relative to the workspace |
| `url` | The address of Unpatched. Default: `https://unpatched.app` |

The step waits until Unpatched has read the SBOM, and fails when that does not work. It does not fail because of vulnerabilities.

It needs a Linux runner with Docker, curl and jq, such as `ubuntu-latest`. Elsewhere, `send-sbom.sh` does the same without GitHub.

## License

[MIT](LICENSE)
