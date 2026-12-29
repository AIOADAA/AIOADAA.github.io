"use strict";

const toggle = document.getElementById("btn-lang");
const copy = Array.from(document.querySelectorAll("[data-ko]"), el => [el, ...el.childNodes]);

function translate(lang) {
  const ko = lang === "ko";
  document.documentElement.lang = lang;
  for (const [el, ...english] of copy) {
    if (ko) el.textContent = el.dataset.ko;
    else el.replaceChildren(...english);
  }
  document.title = document.querySelector("h1").textContent;
  toggle.lang = ko ? "en" : "ko";
  toggle.textContent = ko ? "EN" : "KO";
  toggle.setAttribute("aria-label", ko ? "Read in English" : "한국어로 보기");
}

try {
  if (localStorage.getItem("dohyeon_lang") === "ko") translate("ko");
} catch {}
toggle.onclick = () => {
  const lang = document.documentElement.lang === "ko" ? "en" : "ko";
  translate(lang);
  try { localStorage.setItem("dohyeon_lang", lang); } catch {}
};
