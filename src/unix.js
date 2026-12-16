import fs from 'node:fs'
import {canonical,contains} from './policy.js'
import {message} from './messages.js'

// Keep DSH's default read-only root, private process namespace and writable roots.
// Resolve overlapping rules before mounting; mount order is not policy precedence.
export function plan(state, extra=[]) {
  const writes = state.mode==='workspace-write' ? extra.map(canonical) : []
  const targets = new Set([...writes,...state.rules.map(r=>canonical(r.base))])
  const result=[]
  for (const base of [...targets].sort((a,b)=>a.length-b.length)) {
    const winner=state.lookup(base)
    const access=winner?.access ?? (writes.some(w=>contains(w,base))?'write':'read')
    const parent=result.findLast(r=>contains(r.base,base))
    if ((parent?.access ?? 'read')===access) continue
    result.push({base,access})
  }
  return result
}

export function linuxArgs(state, extra=[]) {
  const cmd=['/usr/bin/bwrap','--die-with-parent','--unshare-pid','--new-session','--ro-bind','/','/','--dev','/dev','--proc','/proc']
  if (state.offline) cmd.push('--unshare-net')
  const masked=[]
  const mounts=plan(state,extra)
  if (state.mode==='workspace-write' && !state.lookup('/tmp')) cmd.push('--tmpfs','/tmp')
  for (const {base,access} of mounts) {
    const file=fs.statSync(base,{throwIfNoEntry:false})
    if (!file) continue
    if (base==='/tmp' && access==='write') continue
    if (base==='/' || contains('/proc',base) || contains('/dev',base)) throw new Error(`${message('mount')}: ${base}`)
    if (access==='deny' || access==='secret') {
      if (file.isDirectory()) {
        cmd.push('--tmpfs',base)
        masked.push(base)
      } else cmd.push('--ro-bind','/dev/null',base)
    } else cmd.push(access==='write'?'--bind':'--ro-bind',base,base)
  }
  for (const base of masked.reverse()) cmd.push('--remount-ro',base)
  return cmd
}

export function macArgs(state,extra=[]) {
  const lines=['(version 1)','(allow default)','(deny file-write*)']
  for (const {base,access} of plan(state,extra)) {
    const filter=`(subpath ${JSON.stringify(base)})`
    lines.push(`(${['secret','deny'].includes(access)?'deny':'allow'} file-read* ${filter})`,
      `(${access==='write'?'allow':'deny'} file-write* ${filter})`)
  }
  if (state.offline) lines.push('(deny network*)')
  return ['/usr/bin/sandbox-exec','-p',lines.join('\n')]
}
