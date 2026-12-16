import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {registerHooks} from 'node:module'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {apply} from '../index.js'

// A small, in-memory host contract. Resolve only the four imported DSH
// modules; never read a user profile or make a change to a running host.
function host(t) {
  const modules = new Map([
    ['fs-sandbox', 'module.exports={SandboxedFileSystem:class { lstat(){} checkedTarget(){} listDir(){} stat(){} readText(){return this.marker} streamText(){} readBytes(){} readByteRange(){} }}'],
    ['fs', 'module.exports={FsError:Error}'],
    ['sandbox-local', 'module.exports={LocalSandboxProvider:class { confine(){return this.marker} }}'],
    ['sandbox', 'module.exports={}'],
  ])
  const prefix = '@deepseek-ai/dsh-'
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier.startsWith(prefix) && modules.has(specifier.slice(prefix.length))) {
        return {url:`fixture:${specifier.slice(prefix.length)}`,format:'commonjs',shortCircuit:true}
      }
      return next(specifier,context)
    },
    load(url,context,next) {
      if (!url.startsWith('fixture:')) return next(url,context)
      return {format:'commonjs',source:modules.get(url.slice(8)),shortCircuit:true}
    },
  })
  t.after(()=>hooks.deregister())
  const cleanup=[]
  const listeners=new Set()
  const track=fn=>{listeners.add(fn);cleanup.push(()=>listeners.delete(fn))}
  const ctx={
    profileContext:{dir:fileURLToPath(new URL('.',import.meta.url)),installAnchor:fileURLToPath(import.meta.url)},
    effect(fn){cleanup.push(fn())},on(name,fn){assert.equal(name,'tools/execute');track(fn)},
    tools:{guard:track},get:()=>undefined,
  }
  return {ctx,listeners,dispose(){while(cleanup.length) cleanup.pop()()}}
}

test('the patch adds one row and never disables host services',()=>{
  const patch=readFileSync(new URL('../cordis.patch.yml',import.meta.url),'utf8')
  assert.match(patch,/^- insert:/)
  assert.doesNotMatch(patch,/disabled:|^\s*- id: (fs-sandbox|sandbox)\s*$/m)
  assert.equal(patch.match(/- id:/g)?.length,1)
})

test('repeated activation preserves service instances and restores original methods',async t=>{
  const {ctx,listeners,dispose}=host(t)
  const {createRequire}=await import('node:module')
  const r=createRequire(import.meta.url)
  const files=ctx.fs=new (r('@deepseek-ai/dsh-fs-sandbox').SandboxedFileSystem)()
  const runner=ctx.sandbox=new (r('@deepseek-ai/dsh-sandbox-local').LocalSandboxProvider)()
  files.marker='host read'
  runner.marker='host command'
  const read=files.readText,confine=runner.confine
  for(let i=0;i<2;i++) {
    try {
      apply(ctx)
      assert.equal(ctx.fs,files)
      assert.equal(ctx.sandbox,runner)
      assert.notEqual(files.readText,read)
      assert.notEqual(runner.confine,confine)
      assert.equal(files.readText(),'host read')
      assert.equal(runner.confine(),'host command')
      assert.equal(listeners.size,2)
    } finally {dispose()}
    assert.equal(files.readText,read)
    assert.equal(runner.confine,confine)
    assert.equal(listeners.size,0)
    assert.deepEqual(Object.getOwnPropertyNames(files),['marker'])
    assert.deepEqual(Object.getOwnPropertyNames(runner),['marker'])
  }
})
