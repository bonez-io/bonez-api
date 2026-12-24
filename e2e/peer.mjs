// Copyright (c) 2026 Bonez and contributors
// SPDX-License-Identifier: MPL-2.0

import assert from 'node:assert/strict'
import { Bonez, BonezMCP, ApiError, RunTimeoutError } from '@bonez-io/sdk'

const client = new Bonez({url: process.env.BONEZ_URL, token: process.env.BONEZ_TOKEN})
const [action, name, key, etag] = process.argv.slice(2)
if (action === 'inventory') {
  try {
    const options = ['agents', 'loops'].includes(name) ? {limit: 2} : {}
    console.log(JSON.stringify(name === 'workspace' ? await client.workspace.get() : await client.workspace[name].list(options)))
  } catch (e) {
    if (!(e instanceof ApiError)) throw e
    console.log(JSON.stringify({error: e.status, code: e.code}))
  }
} else if (action === 'mcp') {
  const mcp = new BonezMCP({url: process.env.BONEZ_MCP_URL, personToken: process.env.BONEZ_MCP_TOKEN})
  const names = (await mcp.discover()).map(tool => tool.name)
  const result = await mcp.call(name, {limit: 2})
  const payload = typeof result === 'string' ? JSON.parse(result) : result
  console.log(JSON.stringify({names, handles: payload.output.items.map(item => item.handle)}))
} else if (action === 'edit') {
  const skills = client.workspace.skills
  const current = await skills.get(name)
  assert.equal(current.id, key)
  assert.equal(current.etag, etag)
  console.log(JSON.stringify(await skills.update(current, {...current.spec, body: 'Check the dependencies.'})))
} else if (action === 'timeout') {
  await assert.rejects(client.runtime.runs.wait(name, {timeoutMs: 1000}), RunTimeoutError)
  const run = await client.runtime.runs.get(name)
  assert.equal(run.terminal, false)
  console.log(JSON.stringify({id: run.id}))
} else if (action === 'retry') {
  console.log(JSON.stringify(await client.runtime.loops.run(name, {requestId: key, input: {}})))
} else {
  throw new Error('unknown action')
}
