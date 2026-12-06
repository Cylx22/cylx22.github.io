
import type { SvgComponent } from "astro/types"
import GitHub from "@/assets/icons/github.svg"
import HackTheBox from "@/assets/icons/hackthebox.svg"
import RSS from "@/assets/icons/rss.svg"

export const SITE = {
  title: "Cylx's Blog",
  description: "Offensive security, pentest write-ups and security research.",
  locale: "en-US",
  dir: "ltr",
  defaultPageImage: "/static/cylx-social.png",
  defaultPostImage: "/static/cylx-social.png",
} as const

export const NAVIGATION = [
  { href: "/", label: "Home" },
  { href: "/blog", label: "Blog" },
  { href: "/write-ups", label: "Write-ups" },
  { href: "/projects", label: "Projects" },
  { href: "/about", label: "About" },
  { href: "/search", label: "Search" },
]

export const SOCIALS: { href: string; label: string; icon: SvgComponent }[] = [
  { href: "https://github.com/Cylx22", label: "GitHub", icon: GitHub },
  { href: "https://profile.hackthebox.com/profile/019cb983-c303-7251-8245-75a03c934a5c", label: "Hack The Box", icon: HackTheBox },
  { href: "/rss.xml", label: "RSS", icon: RSS },
]

export const DISCORD_USERNAME = "Cylx22"