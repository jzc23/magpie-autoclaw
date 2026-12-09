(async () => {
  const DEFAULT_PORT = 18492
  let actionTab = ""
  window.magpie.onAction?.((act) => {
    const pid = String(act?.provider?.id ?? "")
    if (pid.includes("autoclaw-cn")) actionTab = "sms"
    else if (pid.includes("autoclaw-global")) actionTab = "oauth"
  })

  const theme = await window.magpie.ready
  let port = DEFAULT_PORT
  let publicUrl = ""
  try {
    const opts = await window.magpie.options.get()
    if (opts && Number(opts.oauthPort) > 0) port = Number(opts.oauthPort)
    if (opts && typeof opts.publicUrl === "string" && opts.publicUrl.trim()) {
      publicUrl = opts.publicUrl.trim().replace(/\/+$/, "")
    }
  } catch {}

  const qs = new URLSearchParams({
    theme: theme && theme.dark ? "dark" : "light",
    lang: (theme && theme.lang) || "zh",
  })
  if (actionTab) qs.set("tab", actionTab)

  // 1. Modern Magpie Web provides magpie.service (/_magpie/plugin/<tok>/_magpie/service/)
  //    which reverse-proxies directly to the plugin's 127.0.0.1:<port> service without 127.0.0.1 in the browser.
  if (window.magpie.service) {
    const base = window.magpie.service.replace(/\/?$/, "/")
    location.replace(`${base}?${qs.toString()}`)
    return
  }

  // 2. Explicit custom publicUrl configured by user in plugin options
  if (publicUrl) {
    location.replace(`${publicUrl}/?${qs.toString()}`)
    return
  }

  // 3. Local Magpie Desktop or local loopback browser
  const host = String(location.hostname || "").toLowerCase()
  const isLocal =
    location.protocol === "wails:" ||
    location.protocol === "file:" ||
    host === "" ||
    host === "127.0.0.1" ||
    host === "localhost" ||
    host === "::1" ||
    host === "[::1]"

  if (isLocal) {
    location.replace(`http://127.0.0.1:${port}/?${qs.toString()}`)
    return
  }

  // 4. Remote browser on an older Magpie Web that doesn't yet support magpie.page.service:
  //    Never redirect to broken 127.0.0.1 — explain clearly how to proceed.
  const titleEl = document.getElementById("title")
  const msgEl = document.getElementById("msg")
  if (titleEl) titleEl.textContent = "当前 Magpie Web 版本尚未启用插件服务反代"
  if (msgEl) {
    msgEl.textContent =
      "检测到你正在通过远程浏览器访问 Magpie Web，但当前 Magpie 版本未提供 magpie.service 反向代理地址（直接跳转 127.0.0.1 会拒绝连接）。请将 Magpie 升级到最新版本，或在插件选项中配置 publicUrl（反代至服务器 18492 端口的公网地址），或直接使用「导入已有账号 JSON / 手动 OAuth 登录」。"
  }
})()
