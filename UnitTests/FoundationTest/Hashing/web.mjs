// SPDX-License-Identifier: CC0-1.0
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { loadHash } from '../../../web/fluxion_hash.mjs';
const runtime=await loadHash(await fs.readFile(process.argv[2]));
const api=runtime.exports;
assert.equal(api.fx_hash_abi_version(),2);
const input=runtime.allocate(9),state=runtime.allocate(api.fx_hash_state_size());
try {
    runtime.memory().set(new TextEncoder().encode('123456789'),input);
    assert.equal(api.fx_hash_crc32(input,9)>>>0,0xCBF43926);
    assert.equal(api.fx_hash_init(state,4),0);api.fx_hash_update(state,input,9);
    assert.equal(BigInt.asUintN(64,api.fx_hash_final(state)),BigInt.asUintN(64,api.fx_hash_xx64(input,9,0n)));
}finally{runtime.free(state);runtime.free(input);}
console.log('Browser-compatible hash WASM tests passed');
