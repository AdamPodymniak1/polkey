(() => {
  let lastContextTarget = null;

  document.addEventListener("contextmenu", (event) => {
    lastContextTarget = event.target;
  }, true);

  function isVisible(element) {
    return element.offsetWidth > 0 || element.offsetHeight > 0 || element.getClientRects().length > 0;
  }

  function setValue(element, value) {
    element.value = value;
    element.dispatchEvent(new Event("input", { bubbles: true }));
    element.dispatchEvent(new Event("change", { bubbles: true }));
    element.dispatchEvent(new Event("blur", { bubbles: true }));
  }

  function fillScope() {
    if (lastContextTarget && lastContextTarget.isConnected && lastContextTarget.closest) {
      const form = lastContextTarget.closest("form");
      if (form) return form;
    }
    return document;
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!sender || sender.id !== chrome.runtime.id) return;
    const page = VaultSecurity.describePage(window.location.href);

    if (message.type === "ASK_LOGIN_THEN_ACTION") {
      if (!page) {
        alert("ESP32 Hardware Vault\n\nPasswords can only be used on HTTPS pages.");
        return;
      }
      const userLogin = prompt(`ESP32 Hardware Vault\n\nEnter the login/username you use for ${page.site}:`);
      if (userLogin !== null && userLogin.trim() !== "") {
        chrome.runtime.sendMessage({
          target: "dashboard",
          type: message.action,
          login: userLogin.trim()
        });
      }
      return;
    }

    if (message.type === "FILL_CREDENTIALS" && message.password) {
      if (!page || page.key !== message.pageKey) {
        sendResponse({ filled: false });
        return;
      }
      const scope = fillScope();
      scope.querySelectorAll('input[type="password"]:not([disabled])').forEach((pw) => {
        if (isVisible(pw)) setValue(pw, message.password);
      });

      if (message.login) {
        const textInputs = scope.querySelectorAll('input[type="text"]:not([disabled]), input[type="email"]:not([disabled])');
        textInputs.forEach((txt) => {
          if (isVisible(txt)) {
            const ident = (txt.name + txt.id).toLowerCase();
            if (ident.includes('user') || ident.includes('email') || ident.includes('login') || ident.includes('id') || textInputs.length === 1) {
              setValue(txt, message.login);
            }
          }
        });
      }
      sendResponse({ filled: true });
    }
  });
})();
