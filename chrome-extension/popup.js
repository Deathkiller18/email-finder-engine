const ENGINE_BASE = "http://127.0.0.1:4310";

function extractLinkedInFromActiveDom() {
  const url = location.href.split("?")[0];
  const slug = (location.pathname.match(/\/(?:in|pub)\/([^/]+)/i) || [])[1] || "";
  const clean = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const main = document.querySelector("main") || document;

  const titleName = clean((document.title || "").replace(/\s*\|\s*LinkedIn.*$/i, "").split(" - ")[0]);
  const sticky =
    [...main.querySelectorAll(`a[href*="/in/${slug}"][aria-label], a[href*="/in/"][aria-label]`)].find(
      (a) => !/photo/i.test(a.getAttribute("aria-label") || "") && a.querySelectorAll("p").length >= 2,
    );
  const stickyPs = sticky ? [...sticky.querySelectorAll("p")].map((p) => clean(p.innerText)).filter(Boolean) : [];
  const heading = clean(
    main.querySelector('a[componentkey^="ProfileVerificationTriggerRef-"] h2')?.innerText ||
      main.querySelector('[id*="Topcard"] h2')?.innerText ||
      main.querySelector("h1")?.innerText,
  );
  const fullName = heading || clean(sticky?.getAttribute("aria-label")) || stickyPs[0] || titleName;

  let headline = clean(main.querySelector(".text-body-medium.break-words")?.innerText) || stickyPs[1] || "";
  if (!headline) {
    const card =
      main.querySelector('[id*="Topcard"]') ||
      main.querySelector('a[componentkey^="ProfileVerificationTriggerRef-"]')?.closest("section, div[class]")?.parentElement;
    const ps = card
      ? [...card.querySelectorAll("p")]
          .filter((p) => p.getBoundingClientRect().width > 0)
          .map((p) => clean(p.innerText))
          .filter(
            (t) =>
              t &&
              t !== fullName &&
              !/^(He|She|They)\//i.test(t) &&
              !/^[·•\s]*(?:1st|2nd|3rd\+?)$/i.test(t) &&
              !/\bconnections\b|\bfollowers\b|Contact info/i.test(t),
          )
      : [];
    headline = ps[0] || "";
  }

  let company = clean(
    main.querySelector('[aria-label*="Current company"]')?.innerText ||
      main.querySelector('button[aria-label*="Current company"]')?.innerText,
  );
  if (!company) {
    const expH2 = [...main.querySelectorAll("h2")].find((h) => /^Experience$/i.test(clean(h.innerText)));
    let expRoot = main.querySelector('[id*="Experience"]') || expH2;
    for (let i = 0; i < 5 && expRoot && !expRoot.querySelector('a[href*="/company/"]'); i++) {
      expRoot = expRoot.parentElement;
    }
    const expLink = expRoot
      ? [...expRoot.querySelectorAll('a[href*="/company/"]')].find((a) => {
          const ps = [...a.querySelectorAll("p")].map((p) => clean(p.innerText));
          return (ps.length >= 2 || a.querySelector('svg[aria-label$=" logo"]')) && !ps.some((x) => /\bfollowers\b/i.test(x));
        })
      : null;
    if (expLink) {
      const logoLabel = clean(expLink.querySelector('svg[aria-label$=" logo"]')?.getAttribute("aria-label")).replace(/\s+logo$/i, "");
      if (logoLabel) {
        company = logoLabel;
      } else {
        const eps = [...expLink.querySelectorAll("p")].map((p) => clean(p.innerText)).filter(Boolean);
        const empLine = eps.find((x) => x.includes("·") && /(?:full-time|part-time|internship|contract|freelance|self-employed)/i.test(x));
        if (empLine) {
          company = clean(empLine.split("·")[0]);
        } else if (eps.length >= 2 && /\d+\s*(?:yr|yrs|mo|mos)/i.test(eps[1])) {
          company = eps[0];
        } else {
          company = eps[1] || eps[0] || "";
        }
      }
    }
  }
  if (!company && headline) {
    const match = /(?:\bat\s+|@\s*)([^|·,]+)/i.exec(headline);
    if (match) company = clean(match[1]);
  }

  return { linkedinUrl: url, fullName, title: headline, companyName: company };
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const note = document.getElementById("note");
  if (!tab?.id || !/linkedin\.com\/(?:in|pub)\//i.test(tab.url || "")) {
    note.textContent = "Open a LinkedIn profile tab (/in/...) first.";
    document.getElementById("findBtn").disabled = true;
    return;
  }

  const [{ result }] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: extractLinkedInFromActiveDom,
  });

  document.getElementById("url").value = result.linkedinUrl || "";
  document.getElementById("fullName").value = result.fullName || "";
  document.getElementById("title").value = result.title || "";
  document.getElementById("company").value = result.companyName || "";
  note.textContent = "Extracted from your active LinkedIn tab (no authwall!).";
}

document.getElementById("findBtn").addEventListener("click", async () => {
  const statusEl = document.getElementById("status");
  statusEl.style.display = "block";
  statusEl.textContent = "Running discovery & verification...";

  try {
    const res = await fetch(`${ENGINE_BASE}/api/v1/discover/from-linkedin`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        linkedinUrl: document.getElementById("url").value,
        fullName: document.getElementById("fullName").value,
        title: document.getElementById("title").value,
        companyOrDomain: document.getElementById("company").value,
        enableSmtp: true,
        prospectedForTeam: true,
      }),
    });
    const data = await res.json();
    if (data.needsInput) {
      statusEl.textContent = "Please enter Company Name or Domain above and retry.";
      return;
    }
    if (data.error) {
      statusEl.textContent = `Error: ${data.error}`;
      return;
    }
    const c = data.contact;
    statusEl.innerHTML =
      `<strong>${c.email || "No email"}</strong> (${c.email_status})<br>` +
      `Domain: ${data.domainResolution.domain} (${data.domainResolution.source})<br>` +
      `Confidence: ${c.extrapolated_email_confidence != null ? Math.round(c.extrapolated_email_confidence * 100) + "%" : "Verified"}`;
  } catch (err) {
    statusEl.textContent = `Could not reach ${ENGINE_BASE}. Start server with "npm start" first. (${err.message})`;
  }
});

document.getElementById("openBtn").addEventListener("click", () => {
  const p = new URLSearchParams({
    linkedinUrl: document.getElementById("url").value,
    fullName: document.getElementById("fullName").value,
    title: document.getElementById("title").value,
    companyName: document.getElementById("company").value,
    autoStart: "1",
  });
  chrome.tabs.create({ url: `${ENGINE_BASE}/?${p.toString()}` });
});

init().catch((err) => {
  document.getElementById("note").textContent = `Error: ${err.message}`;
});
