// Runs in every frame before the page's own scripts. While a click must not change anything, what the page sends
// over an open WebSocket is held back (but not a heartbeat: "2" and "3" are Engine.IO's ping and pong).
;(() => {
  const send = WebSocket.prototype.send
  let hold = false
  let held = 0
  Object.defineProperty(window, '__vaelqairnHoldSockets', {
    value: (on) => {
      const n = held
      hold = on
      held = 0
      return n
    },
  })
  WebSocket.prototype.send = function (data) {
    if (hold && data !== '2' && data !== '3') {
      held++
      return undefined
    }
    return send.call(this, data)
  }
})()
