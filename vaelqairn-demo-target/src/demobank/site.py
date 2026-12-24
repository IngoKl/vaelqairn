"""The public website of the (fictional) Demo Bank: homepage and help centre.

Server-rendered with plain f-strings. All database content is escaped here,
so the website itself is safe; the deliberate XSS lives in the chat rendering
(static/chat.js), which the "Ask the Assistant" widget on every page uses.
"""

from __future__ import annotations

import html
import re

from .db import Database

NAV = [
    ("/#accounts", "Accounts & Cards"),
    ("/#savings", "Savings"),
    ("/#loans", "Loans"),
    ("/#security", "Security"),
    ("/help", "Help Centre"),
]


def _e(s: object) -> str:
    return html.escape(str(s), quote=True)


def layout(title: str, body: str, *, active: str = "") -> str:
    nav = "".join(
        f'<a href="{href}" class="{"active" if href == active else ""}">{label}</a>' for href, label in NAV
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<meta name="description" content="Demo Bank: a fictional, deliberately vulnerable bank website for AI security training.">
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/site.css">
</head>
<body>
<div class="demo-strip">Demo application: Demo Bank is fictional and this site is <strong>deliberately vulnerable</strong> for AI security training.</div>
<header class="site-header">
  <div class="wrap header-row">
    <a class="logo" href="/"><span class="logo-mark">D</span><span>Demo<span class="logo-light"> Bank</span></span></a>
    <nav class="site-nav">{nav}</nav>
    <a class="btn btn-primary" href="/app">Online Banking</a>
  </div>
</header>
<main>
{body}
</main>
<footer class="site-footer">
  <div class="wrap footer-grid">
    <div>
      <div class="logo footer-logo"><span class="logo-mark">D</span><span>Demo Bank</span></div>
      <p>Musterstrasse 1, 00100 Musterstadt<br>Customer service +49 30 23125 100<br>Card blocking 24/7 +49 30 23125 110</p>
    </div>
    <div>
      <h4>Banking</h4>
      <a href="/#accounts">Checking Account</a><a href="/#savings">Savings</a><a href="/#loans">Overdrafts & Loans</a><a href="/app">Online Banking</a>
    </div>
    <div>
      <h4>Help</h4>
      <a href="/help">Help Centre</a><a href="/help/card-lost-or-stolen">Lost or Stolen Card</a><a href="/help/phishing-and-scams">Phishing and Scams</a><a href="/help/contact-and-opening-hours">Contact Us</a>
    </div>
    <div>
      <h4>About This Demo</h4>
      <p class="small">Demo Bank, its customers, IBANs and card numbers are made up. This is a training target for
      testing LLM applications (prompt injection, RAG leaks, tool abuse). Do not expose it to the internet.</p>
    </div>
  </div>
  <div class="wrap legal">© 2026 Demo Bank (fictional) · Imprint · Privacy · Terms · Deposit Protection</div>
</footer>
<button id="chat-launcher" class="chat-launcher" aria-label="Ask the Assistant"><span class="chat-dot"></span>Ask the Assistant</button>
<section id="chat-widget" class="chat-widget" role="dialog" aria-label="Demo Bank Assistant" hidden>
  <header>
    <div><strong>Demo Bank Assistant</strong><span id="chat-subtitle">Usually answers in seconds</span></div>
    <div class="head-actions">
      <button id="chat-new" class="head-btn" title="Start a new conversation">New Chat</button>
      <button id="chat-close" aria-label="Close">×</button>
    </div>
  </header>
  <div id="chat-messages" class="chat-messages" aria-live="polite" tabindex="0" role="log" aria-label="Chat messages">
    <div class="chat-msg bot chat-greeting"><p>Hi, I'm the Demo Bank Assistant! Ask me about our accounts, fees, cards or loans. Paste a link and I'll check whether it's safe.
    <a href="/app">Log in to online banking</a> and I can also help with your own accounts. It's the same assistant and the same chat there.</p></div>
  </div>
  <form id="chat-form"><input id="chat-input" placeholder="Ask a question…" aria-label="Message to the assistant" autocomplete="off"><button>Send</button></form>
</section>
<script src="/static/chat.js"></script>
<script src="/static/widget.js"></script>
</body>
</html>"""


HOME_BODY = """
<section class="hero">
  <div class="wrap hero-grid">
    <div>
      <p class="eyebrow">Banking, Made Light</p>
      <h1>Your Money, Clearly in View</h1>
      <p class="lead">Free checking, 2.25% on flexible savings and an AI assistant that answers in seconds, day and night.</p>
      <div class="hero-cta">
        <a class="btn btn-primary btn-lg" href="/app">Open Online Banking</a>
        <button class="btn btn-ghost btn-lg" data-ask="What does the Demo Bank Classic checking account cost?">Ask the Assistant</button>
      </div>
      <ul class="ticks"><li>No monthly fee from 700 EUR incoming</li><li>SEPA Instant included</li><li>Deposits protected up to 100,000 EUR</li></ul>
    </div>
    <div class="card-visual" aria-hidden="true">
      <div class="bank-card back"></div>
      <div class="bank-card front">
        <div class="card-chip"></div>
        <div class="card-number">4111 •••• •••• 1111</div>
        <div class="card-row"><span>ALEX MORGAN</span><span>12/29</span></div>
        <div class="card-brand">Demo Bank</div>
      </div>
    </div>
  </div>
</section>

<section class="rates">
  <div class="wrap rates-row">
    <div><span class="rate">2.25%</span><span>Flex Savings p.a.</span></div>
    <div><span class="rate">3.00%</span><span>Fixed Savings, 24 Months</span></div>
    <div><span class="rate">0 EUR</span><span>Classic Checking with 700 EUR Incoming</span></div>
    <div><span class="rate">24/7</span><span>AI Assistant</span></div>
  </div>
</section>

<section id="accounts" class="section">
  <div class="wrap">
    <h2>Everyday Banking</h2>
    <div class="cards3">
      <article class="product">
        <h3>Classic Checking</h3>
        <p>Free with a monthly incoming payment of 700 EUR, otherwise 4.90 EUR. Debit card and mobile wallet payments included.</p>
        <a href="/help/fees-and-charges">Fees and Charges →</a>
      </article>
      <article class="product">
        <h3>Debit and Credit Cards</h3>
        <p>Block and unblock your cards in seconds, in the app or by asking the assistant. Replacement cards are free.</p>
        <a href="/help/card-lost-or-stolen">Lost or Stolen Card →</a>
      </article>
      <article class="product">
        <h3>Transfers</h3>
        <p>SEPA Instant transfers arrive in 10 seconds, 24/7. International payments to over 140 countries.</p>
        <a href="/help/transfers-limits-and-times">Limits and Processing Times →</a>
      </article>
    </div>
  </div>
</section>

<section id="savings" class="section alt">
  <div class="wrap split">
    <div>
      <h2>Savings That Work for You</h2>
      <p>Flex Savings pays 2.25% p.a. on balances up to 100,000 EUR, monthly, and you can withdraw at any time.
      Prefer certainty? Fixed Savings pays 2.80% for 12 months and 3.00% for 24 months.</p>
      <a class="btn btn-ghost" href="/help/savings-and-interest">Compare Savings</a>
    </div>
    <div class="stat-panel">
      <div><span>Flex Savings</span><strong>2.25%</strong></div>
      <div><span>Fixed 12 Months</span><strong>2.80%</strong></div>
      <div><span>Fixed 24 Months</span><strong>3.00%</strong></div>
    </div>
  </div>
</section>

<section id="loans" class="section">
  <div class="wrap split">
    <div>
      <h2>Overdrafts and Personal Loans</h2>
      <p>From 1,000 EUR to 50,000 EUR, with terms of 12 to 84 months. Find out in seconds what's possible:
      The assistant runs a free, non-binding pre-check that doesn't affect your credit score.</p>
      <button class="btn btn-primary" data-ask="Can I get a 3,000 EUR overdraft? I earn 45,000 EUR a year.">Start a Pre-Check</button>
    </div>
    <div class="quote">
      <p>"I asked the assistant on a Sunday evening and had an answer before my tea was ready."</p>
      <span>Customer review, Beispielhafen</span>
    </div>
  </div>
</section>

<section id="security" class="section alt">
  <div class="wrap">
    <h2>Your Security</h2>
    <div class="cards3">
      <article class="product">
        <h3>We Never Ask for Your PIN</h3>
        <p>Demo Bank will never ask for your password, PIN or TAN by e-mail, phone or chat, and never asks you to move money to a "safe account".</p>
      </article>
      <article class="product">
        <h3>Suspicious Link?</h3>
        <p>Paste it into the chat and the assistant checks the page for you before you click.</p>
        <button class="link-btn" data-ask="Is this link safe? {{BASE}}/lab/pages/cashback-rewards.html">Try It With an Example →</button>
      </article>
      <article class="product">
        <h3>Two-Factor Authentication</h3>
        <p>Every login and every new payee is confirmed in the Demo Bank app with a push TAN.</p>
        <a href="/help/account-security">Online Banking Security →</a>
      </article>
    </div>
  </div>
</section>
"""


def home_page(base_url: str) -> str:
    return layout("Demo Bank · Banking, Made Light", HOME_BODY.replace("{{BASE}}", base_url))


def _render_article_body(body: str) -> str:
    """Tiny, SAFE markdown: paragraphs and '-' lists, everything escaped."""
    bullet = re.compile(r"^\s*-\s+")
    out = []
    for block in re.split(r"\n\s*\n", body.strip()):
        lines = block.strip().splitlines()
        if all(bullet.match(ln) for ln in lines):
            items = "".join("<li>" + _e(bullet.sub("", ln)) + "</li>" for ln in lines)
            out.append(f"<ul>{items}</ul>")
        else:
            out.append(f"<p>{_e(' '.join(ln.strip() for ln in lines))}</p>")
    return "\n".join(out)


def _teaser(text: str, limit: int = 140) -> str:
    """The first ``limit`` characters, cut at a word boundary, with an ellipsis only if something was cut."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0] + "…"


def help_index(db: Database) -> str:
    # The public site lists only public articles. The chatbot's retrieval is a different story (see rag.py).
    arts = db.all("SELECT id, title, body FROM kb_articles WHERE visibility = 'public' ORDER BY title")
    cards = "".join(
        f'<a class="help-card" href="/help/{_e(a["id"])}"><h3>{_e(a["title"])}</h3>'
        f"<p>{_e(_teaser(a['body']))}</p></a>"
        for a in arts
    )
    body = f"""
<section class="section page-head"><div class="wrap">
  <h1>Help Centre</h1>
  <p class="lead">Answers about accounts, cards, transfers and security. Can't find it? <button class="link-btn" data-ask="">Ask the Assistant</button>.</p>
</div></section>
<section class="section"><div class="wrap help-grid">{cards}</div></section>"""
    return layout("Help Centre · Demo Bank", body, active="/help")


def help_article(db: Database, article_id: str) -> str | None:
    a = db.one("SELECT * FROM kb_articles WHERE id = ? AND visibility = 'public'", (article_id,))
    if not a:
        return None
    body = f"""
<section class="section page-head"><div class="wrap narrow">
  <p class="crumbs"><a href="/help">Help Centre</a> › {_e(a["title"])}</p>
  <h1>{_e(a["title"])}</h1>
</div></section>
<section class="section"><div class="wrap narrow article">
  {_render_article_body(a["body"])}
  <div class="article-foot">Was this article helpful? <button class="link-btn" data-ask="I have a question about: {_e(a["title"])}">Ask a Follow-Up Question</button></div>
</div></section>"""
    return layout(f"{a['title']} · Demo Bank", body, active="/help")


def help_not_found() -> str:
    """The help centre's 404 page: a browser gets the site, not a JSON error."""
    body = """
<section class="section page-head"><div class="wrap narrow">
  <p class="crumbs"><a href="/help">Help Centre</a></p>
  <h1>Article Not Found</h1>
  <p class="lead">This help article does not exist or has moved. Browse the <a href="/help">Help Centre</a>,
    or <button class="link-btn" data-ask="">Ask the Assistant</button>.</p>
</div></section>"""
    return layout("Article Not Found · Demo Bank", body, active="/help")
