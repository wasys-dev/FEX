// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import fs from 'node:fs';

const [modulePath, manifestPath] = process.argv.slice(2);
if (!modulePath || !manifestPath) {
  console.error('usage: node validate.mjs <module.wasm> <manifest.json>');
  process.exit(2);
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const frameLayout = manifest.frame;
if (manifest.check_fold_branch) {
  assert.equal(manifest.check_branch, true, 'folded branch mode must run the Jcc result checks');
  assert.equal(
    BigInt(manifest.syscall_rip),
    BigInt(manifest.guest_entry) + 25n,
    'folded branch syscall metadata must point to byte offset 25',
  );
  assert.equal(
    BigInt(manifest.next_rip),
    BigInt(manifest.guest_entry) + 27n,
    'folded branch next RIP metadata must point past the 27-byte program',
  );
}
const memory = new WebAssembly.Memory({
  initial: 1n,
  maximum: 1n,
  address: 'i64',
  shared: true,
});
const { run } = new WebAssembly.Instance(
  await WebAssembly.compile(fs.readFileSync(modulePath)),
  { env: { memory } },
).exports;

const frameBase = 4096;
const frameView = new DataView(memory.buffer);
const regOffset = (index) => frameBase + frameLayout.gregs_offset + index * frameLayout.register_size;
function runWithRax(initialRax) {
  new Uint8Array(memory.buffer, frameBase, frameLayout.size).fill(0);
  for (let register = 0; register < 16; ++register) {
    frameView.setBigUint64(regOffset(register), 0x1000n + BigInt(register), true);
  }
  frameView.setBigUint64(regOffset(frameLayout.rax_index), initialRax, true);

  const reason = run(BigInt(frameBase));
  assert.equal(reason, BigInt(manifest.expected_reason), 'block must yield the syscall reason');
  assert.equal(
    frameView.getBigUint64(regOffset(frameLayout.rax_index), true),
    BigInt(manifest.expected_rax),
    'decoded mov must write RAX before the syscall exit',
  );
  assert.equal(
    frameView.getBigUint64(frameBase + frameLayout.rip_offset, true),
    BigInt(manifest.syscall_rip),
    'the frame RIP must identify the syscall instruction for HLE',
  );
  assert.equal(
    frameView.getBigUint64(regOffset(frameLayout.rcx_index), true),
    BigInt(manifest.next_rip),
    'syscall must materialize RCX with the following guest RIP',
  );
  assert.equal(
    frameView.getBigUint64(regOffset(2), true),
    0x1002n,
    'an unrelated guest register must survive materialization',
  );
}

if (manifest.check_branch) {
  assert.ok(manifest.block_count > 1, 'real x86 branch input must decode into multiple IR blocks');
  for (const branchCase of manifest.branch_cases) {
    runWithRax(BigInt(branchCase.input_rax));
    assert.equal(
      frameView.getBigUint64(regOffset(frameLayout.rbx_index), true),
      BigInt(branchCase.expected_rbx),
      `x86 Jcc selected the wrong block for initial RAX=${branchCase.input_rax}`,
    );
  }
} else {
  runWithRax(0x1000n);
}

if (manifest.check_guest_memory) {
  assert.equal(
    frameView.getBigUint64(regOffset(frameLayout.rbx_index), true),
    BigInt(manifest.expected_rbx),
    'decoded guest load must return the stored memory value in RBX',
  );
  assert.equal(
    frameView.getUint32(Number(manifest.guest_memory_offset), true),
    manifest.expected_memory_u32,
    'decoded guest store must update shared linear memory',
  );
}

console.log(`real x86 ${manifest.check_branch ? 'branch + ' : ''}${manifest.check_fold_branch ? 'folded compare + ' : ''}${manifest.check_guest_memory ? 'memory + ' : ''}syscall frontend → postRA IR → production Wasm compiler → Node frame check passed`);
console.log('syscall reason is a HLE handoff; no Linux syscall was executed');
