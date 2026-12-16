import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { parse } from 'smol-toml'
import {message} from './messages.js'

export const filename = 'dsh_custom_sandbox.toml'
const sections = ['common', 'read-only', 'workspace-write']
const rights = ['write', 'read', 'deny', 'secret']
const win = process.platform === 'win32'
const key = p => win ? p.toLowerCase() : p
export function contains(parent, child) {
  const rel = path.relative(key(parent), key(child))
  return !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep)
}

// Resolve existing ancestors too, including for write targets that don't exist yet.
export function canonical(p) {
  let current = path.resolve(p)
  const tail = []
  for (;;) {
    try { return path.join(fs.realpathSync.native(current), ...tail) }
    catch (e) {
      if (e.code !== 'ENOENT' || current === path.dirname(current)) throw e
      if (fs.lstatSync(current, {throwIfNoEntry:false})?.isSymbolicLink()) throw e
      tail.unshift(path.basename(current))
      current = path.dirname(current)
    }
  }
}

function invalid(file, field) {
  throw new Error(`${message('config')}: ${file} (${field})`)
}
function table(obj, allowed, file, field) {
  if (obj === undefined) return {}
  if (!obj || ![null,Object.prototype].includes(Object.getPrototypeOf(obj)) ||
      (allowed && Object.keys(obj).some(k => !allowed.includes(k)))) invalid(file, field)
  return obj
}
function load(file) {
  let text, doc
  try {
    const stat = fs.statSync(file)
    if (!stat.isFile() || stat.size > 1024 * 1024) invalid(file, 'size/type')
    text = fs.readFileSync(file, 'utf8')
  } catch (e) {
    if (e.code === 'ENOENT' && !fs.lstatSync(file, {throwIfNoEntry:false})) return {}
    throw e
  }
  try { doc = parse(text.replace(/^\uFEFF/, '')) }
  catch (e) { invalid(file, `TOML:${e.line ?? '?'}`) }
  table(doc, ['sandbox'], file, 'root')
  const cfg = table(doc.sandbox, sections, file, 'sandbox')
  for (const [section, block] of Object.entries(cfg)) {
    table(block, ['filesystem','network'], file, section)
    const net = table(block.network, ['enabled'], file, section+'.network')
    if (net.enabled !== undefined && ![true,false,'ask'].includes(net.enabled)) invalid(file, 'network.enabled')
    const dirs = table(block.filesystem, null, file, section+'.filesystem')
    for (const [name, access] of Object.entries(dirs)) {
      if (!name || name.includes('\0') || !rights.includes(access) ||
          (name.startsWith(':') && ![':minimal',':slash_tmp'].includes(name))) invalid(file, section+'.filesystem')
    }
  }
  return cfg
}

// A single call holds this snapshot; another call always opens both files again.
export function snapshot(policy, {home=os.homedir(), profileDir=process.env.DSH_PROFILE_DIR, minimal=[], temp=os.tmpdir()}={}) {
  const {mode, workspaceRoot:root} = policy
  if (mode === 'danger-full-access') return null
  if (!sections.slice(1).includes(mode) || !path.isAbsolute(root)) throw new Error(message('policy'))
  if (!profileDir || !path.isAbsolute(profileDir)) throw new Error(message('directory'))
  const files = [path.join(profileDir,filename),path.join(root,'.dsh',filename)]
  const configs = files.map(load)
  const rules = []
  const expand = name => {
    if (name === ':slash_tmp') return win ? [temp] : ['/tmp']
    if (name === ':minimal') {
      if (!minimal.length) throw new Error(message('minimal'))
      return minimal
    }
    if (name === '~') return [home]
    if (name.startsWith('~/') || (win && name.startsWith('~\\'))) return [path.resolve(home,name.slice(2))]
    return [path.resolve(root,name)]
  }
  let network = true
  for (const section of ['common',mode]) {
    for (const [source,cfg] of configs.entries()) {
      const block = cfg[section]
      if (block?.network?.enabled !== undefined) network = block.network.enabled
      for (const [name,access] of Object.entries(block?.filesystem ?? {})) {
        for (const target of expand(name)) {
          for (const base of new Set([path.resolve(target),canonical(target)])) {
            rules.push({base,access,source,specific:Number(section===mode)})
          }
        }
      }
    }
  }
  const workspace = canonical(root)
  const explicitRoot = rules.some(r => r.specific && key(r.base)===key(workspace))
  if (!explicitRoot) rules.push({base:workspace,access:mode==='read-only'?'read':'write',source:0,specific:1,implicit:true})
  // Protect each config even under a workspace-wide write grant. A direct override wins.
  for (const file of files.map(canonical)) {
    if (!rules.some(r => r.specific && key(r.base)===key(file))) {
      rules.push({base:file,access:'read',source:1,specific:1,implicit:true})
    }
  }
  rules.sort((a,b) => Number(b.access==='secret')-Number(a.access==='secret') ||
    b.specific-a.specific || b.source-a.source || b.base.length-a.base.length ||
    rights.indexOf(b.access)-rights.indexOf(a.access))
  const lookup = p => rules.find(r => contains(r.base,p))
  function access(p) {
    const raw = path.resolve(root,p)
    if (win && (raw.slice(2).includes(':') || /[ .](?:[\\/]|$)/.test(raw) || raw.startsWith('\\\\'))) return 'deny'
    const resolved = canonical(raw)
    const actual = lookup(resolved)?.access
    if (key(raw)===key(resolved)) return actual
    const original = lookup(raw)?.access
    // A link must never turn a protected target into an allowed one.
    if (original==='secret' || actual==='secret') return 'secret'
    if (original==='deny' || actual==='deny') return 'deny'
    if (original==='read' || actual==='read') return 'read'
    return actual
  }
  return {mode,workspace,files,rules,network,offline:network!==true,lookup,access}
}
