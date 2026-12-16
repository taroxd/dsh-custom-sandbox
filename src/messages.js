import {AsyncLocalStorage} from 'node:async_hooks'

const current = new AsyncLocalStorage()
const messages = {
  offline: ['Network access is disabled by sandbox policy', '沙箱规则已禁用网络访问'],
  askNetwork: ['Allow this network request once?', '是否允许本次网络请求？'],
  notApproved: ['Network request not approved', '网络请求未获批准'],
  config: ['Invalid sandbox configuration', '沙箱配置无效'],
  policy: ['Invalid DSH policy', 'DSH 权限无效'],
  profile: ['Invalid DSH profile', '无效的 DSH 配置环境'],
  directory: ['Missing DSH profile directory', '未找到当前 DSH 配置目录'],
  minimal: ['Cannot resolve :minimal', '无法确定最小运行环境'],
  remote: ['Custom sandbox requires a local execution host', '自定义沙箱仅支持本地执行主机'],
  provider: ['Unsupported service provider', '不兼容的服务实现'],
  search: ['Search failed', '搜索失败'],
  definition: ['Missing search definition', '无法获取搜索工具定义'],
  limit: ['Result limit', '结果上限'],
  mount: ['Unsupported mount', '不支持的挂载'],
  drive: ['Cannot grant access to an entire drive', '无法向整个磁盘授权'],
  system: ['Cannot grant write access to Windows system files', '无法对 Windows 系统文件授权写入'],
  arch: ['An x64-compatible environment is required', '需要 x64 兼容环境'],
  length: ['Windows command line too long', 'Windows 命令行超长'],
  unavailable: ['Custom process sandbox unavailable', '当前环境无法执行自定义进程规则'],
  full: ['DSH handles full access', '完全权限由 DSH 处理'],
}

// Query only when emitting a message, not for each path during a search.
export function localized(ctx,fn) {
  return current.run(()=>{
    const rows=ctx.get('settings')?.describe({redactSecrets:true}) ?? []
    return rows.find(row=>row.ns==='locale' || row.ns==='include:locale')?.value?.preference
      ?? Intl.DateTimeFormat().resolvedOptions().locale
  },fn)
}
export function message(key) {
  return messages[key][languageIndex()]
}
function languageIndex() {
  let language
  try { language=current.getStore()?.() } catch { /* Settings may be unloading. */ }
  return /^zh(?:-|$)/i.test(language) ? 1 : 0
}

export function fileDenial(target,mode,write,marker) {
  const display=target.replace(/[\u0000-\u001f\u007f]/g,c=>`\\u${c.charCodeAt(0).toString(16).padStart(4,'0')}`)
  if (languageIndex()) {
    return `无法${write?'修改':'读取'}“${display}”\n[沙箱：${mode} 模式下禁止访问此文件]`
  }
  return `cannot ${write?'modify':'read'} "${display}"\n${marker}`
}

export function withRetryHint(denial,original,officialHint) {
  if (!original.includes(officialHint)) return denial
  const hint=languageIndex()
    ? '[沙箱：可使用 sandbox_permissions 和 justification 申请所需的最低权限，经用户批准后重试一次]'
    : officialHint
  return `${denial}\n${hint}`
}
