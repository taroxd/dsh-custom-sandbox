import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import {spawnSync} from 'node:child_process'
import {snapshot,filename} from '../src/policy.js'
import {linuxArgs} from '../src/unix.js'

test('Linux: merged TOML -> bubblewrap -> bash child', {skip:process.platform!=='linux'},t=>{
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'custom-sandbox-'))
  t.after(()=>fs.rmSync(home,{recursive:true,force:true}))
  const root=path.join(home,'project')
  for(const dir of ['.dsh','project/.dsh','project/.git','cache','project/private','allowed'])fs.mkdirSync(path.join(home,dir),{recursive:true})
  for (const f of ['hidden','allowed/sample','project/private/key','project/.git/HEAD','project/token'])fs.writeFileSync(path.join(home,f),'synthetic')
  const profileDir=path.join(home,'.dsh','profiles','desktop')
  fs.mkdirSync(profileDir,{recursive:true})
  fs.writeFileSync(path.join(profileDir,filename),`[sandbox.common.filesystem]
"~"="deny"
"~/.dsh"="read"
"~/allowed"="read"
"./private"="secret"
"./token"="secret"
[sandbox.workspace-write.filesystem]
"~/cache"="write"
"./.git"="read"`)
  const config=path.join(root,'.dsh',filename)
  for(const mode of ['read-only','workspace-write']) for(const enabled of [true,false]){
    fs.writeFileSync(config,`[sandbox.${mode}.network]\nenabled=${enabled}\n[sandbox.${mode}.filesystem]\n"private/key"="read"`)
    const state=snapshot({mode,workspaceRoot:root},{home,profileDir})
    const args=linuxArgs(state)
    const script=`set -eu
      test ! -e ../hidden
      test -r ../allowed/sample
      test ! -e private/key
      test ! -s token
      test -r .git/HEAD
      if (echo x >.git/HEAD) 2>/dev/null; then exit 42; fi
      if (echo x >.dsh/${filename}) 2>/dev/null; then exit 43; fi
      ${mode==='workspace-write'?'echo ok >output; echo ok >../cache/output':'test ! -w .'}
      test -r "$BASH"
      test ! -w "$BASH"`
    const result=spawnSync(args[0],[...args.slice(1),'--chdir',root,'--','/bin/bash','--noprofile','--norc','-c',script],{cwd:root,encoding:'utf8'})
    assert.equal(result.status,0,`${result.stderr} ${result.error??''}`)
    assert.equal(args.includes('--unshare-net'),!enabled)
  }
  assert.equal(fs.readFileSync(path.join(root,'output'),'utf8'),'ok\n')
})
