import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {spawnSync} from 'node:child_process'
import {windowsArgs} from '../src/windows.js'
import {snapshot} from '../src/policy.js'

test('PowerShell: clean startup, working cwd, lossless user stderr and exit code',{
  skip:process.platform!=='win32' || !fs.existsSync(new URL('../native/sandbox-x64.exe',import.meta.url)),
},t=>{
  const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'sandbox-ps-'))
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}))
  const cwd=path.join(dir,'project with spaces')
  fs.mkdirSync(cwd)
  fs.writeFileSync(path.join(cwd,'sample'),'ok')
  const state=snapshot({workspaceRoot:cwd,mode:'read-only'},{profileDir:dir})
  const ps=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe')
  // Test a fresh installation, not the workspace binary's integrity label.
  const runner=path.join(dir,'sandbox-x64.exe')
  fs.writeFileSync(runner,fs.readFileSync(new URL('../native/sandbox-x64.exe',import.meta.url)),{flag:'wx'})
  const run=script=>{
    const [,...args]=windowsArgs({...state,offline:true},[ps,'-NoLogo','-NoProfile','-NonInteractive','-Command',script])
    const result=spawnSync(runner,args,{cwd,encoding:'utf8',windowsHide:true,timeout:30000})
    assert.ifError(result.error)
    return result
  }
  const clean=run('Get-Content -LiteralPath sample -ErrorAction Stop')
  assert.equal(clean.status,0,clean.stderr)
  assert.equal(clean.stdout.trim(),'ok')
  assert.equal(clean.stderr,'')
  const text='FileSystem InitializeDefaultDrives'
  const user=run(`[Console]::Error.WriteLine('${text}'); [Console]::Error.Write('x'*65536); exit 17`)
  assert.equal(user.status,17,user.stderr.slice(0,200))
  assert.equal(user.stderr,text+'\r\n'+'x'.repeat(65536))
  const broken=run('if (')
  assert.notEqual(broken.status,0)
  assert.match(broken.stderr,/ParserError/)
})
