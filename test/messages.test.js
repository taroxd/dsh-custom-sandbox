import test from 'node:test'
import assert from 'node:assert/strict'
import {localized,fileDenial,withRetryHint} from '../src/messages.js'

function host(preference) {
  return {get(name) {
    assert.equal(name,'settings')
    return {describe:()=>[{ns:'locale',value:{preference}}]}
  }}
}
test('each concurrent tool call uses one language',async()=>{
  const run=locale=>localized(host(locale),async()=>{
    await Promise.resolve()
    return fileDenial('sample.txt','workspace-write',false,'[sandbox: file access denied under workspace-write mode]')
  })
  const [zh,en,fallback]=await Promise.all(['zh-CN','en','fr'].map(run))
  assert.match(zh,/^\p{Script=Han}+.*sample\.txt.*\n.*workspace-write/u)
  assert.doesNotMatch(zh,/cannot read|file access denied/)
  assert.equal(en,'cannot read "sample.txt"\n[sandbox: file access denied under workspace-write mode]')
  assert.equal(fallback,en)
})
test('mutation hints appear once and only when DSH supplies them',()=>{
  const marker='[sandbox: file access denied under read-only mode]'
  const hint='[sandbox: escalation available]'
  const text=fileDenial('line\nbreak.txt','read-only',true,marker)
  assert.equal(text,`cannot modify "line\\u000abreak.txt"\n${marker}`)
  assert.equal(withRetryHint(text,marker,hint),text)
  assert.equal(withRetryHint(text,`${marker}\n${hint}`,hint),`${text}\n${hint}`)
})
