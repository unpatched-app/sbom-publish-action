// Stands in for Unpatched: accepts one SBOM at a time. Every answer after an upload goes one step
// further: queued, processed, and checked, with one vulnerability of severity high.
import { createServer } from 'node:http'

let components = 0
let questions = 0

createServer(async (request, response) => {
  let answer = (status, body) => {
    response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body))
  }
  let url = new URL(request.url, 'http://localhost')
  if (url.pathname === '/') return answer(200, {})
  if (request.headers.authorization !== 'Bearer test-token') {
    return answer(401, { error: 'Missing or invalid API token' })
  }
  if (request.method === 'POST' && url.pathname === '/api/v1/sboms') {
    let chunks = []
    for await (let chunk of request) chunks.push(chunk)
    let sbom = JSON.parse(Buffer.concat(chunks).toString())
    let purls = sbom.components.map((component) => component.purl ?? '')
    let { artifact, track, source, version, commit } = Object.fromEntries(url.searchParams)
    let hasSystem = purls.some((purl) => purl.startsWith('pkg:apk/'))
    let complete =
      sbom.bomFormat === 'CycloneDX' &&
      purls.some((purl) => purl.startsWith('pkg:npm/is-odd@3.0.1')) &&
      artifact === `test ${hasSystem ? 'image' : 'folder'}` &&
      source === (hasSystem ? 'image' : 'lockfile') &&
      track === 'test' && version && commit
    if (!complete) return answer(400, { error: 'The SBOM or its parameters are not complete' })
    components = purls.length
    questions = 0
    return answer(202, { id: '1', state: 'queued', statusUrl: '/api/v1/sboms/1' })
  }
  if (url.pathname === '/api/v1/sboms/1') {
    questions++
    if (questions === 1) return answer(200, { state: 'queued' })
    if (questions === 2) return answer(200, { state: 'processed', components })
    let vulnerabilities = [
      { severity: 'high', package: 'is-odd', version: '3.0.1', title: 'Says 2 is odd' },
    ]
    return answer(200, { state: 'processed', components, checked: 1, vulnerabilities })
  }
  answer(404, { error: 'Not found' })
}).listen(44100)
