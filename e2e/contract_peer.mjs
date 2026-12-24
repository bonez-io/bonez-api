// Copyright (c) 2026 Bonez and contributors
// SPDX-License-Identifier: MPL-2.0

// JSON lines on stdin/stdout: never put credentials or payloads on a command line.
import { createInterface } from 'node:readline'
import { ApiError, Bonez } from '@bonez-io/sdk'

const options = {url: process.env.BONEZ_URL, expectedOrg: process.env.BONEZ_EXPECTED_ORG}
const client = new Bonez({...options, token: process.env.BONEZ_TOKEN})
for await (const line of createInterface({input: process.stdin})) {
  const {id, args, token} = JSON.parse(line)
  try {
    const sdk = token ? new Bonez({...options, token}) : client
    const result = await sdk.api.call(id, args)
    console.log(JSON.stringify({status: result.status, data: result.data ?? null, etag: result.etag ?? null}))
  } catch (error) {
    if (!(error instanceof ApiError)) throw error
    console.log(JSON.stringify({status: error.status, code: error.code}))
  }
}
