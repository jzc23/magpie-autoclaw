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
  try {
    const opts = await window.magpie.options.get()
    if (opts && Number(opts.oauthPort) > 0) port = Number(opts.oauthPort)
  } catch {}

  const qs = new URLSearchParams({
    theme: theme && theme.dark ? "dark" : "light",
    lang: (theme && theme.lang) || "zh",
  })
  if (actionTab) qs.set("tab", actionTab)

  // On Magpie Web (remote browser / Docker), magpie.service points to
  // /_magpie/plugin/<token>/_magpie/service/ proxied through Magpie's server.
  // On Magpie Desktop, magpie.service is "" and 127.0.0.1 is this machine.
  const base = window.magpie.service
    ? window.magpie.service.replace(/\/?$/, "/")
    : `http://127.0.0.1:${port}/`

  location.replace(`${base}?${qs.toString()}`)
})()
