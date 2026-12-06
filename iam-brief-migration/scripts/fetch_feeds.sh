#!/usr/bin/env bash
# Fetch all IAM brief feeds in parallel into ./feeds (override with FEED_DIR).
# Requires outbound HTTPS. Feeds that fail or return HTML are skipped by parse_feeds.py.
set -u
FEED_DIR="${FEED_DIR:-./feeds}"
mkdir -p "$FEED_DIR"
cd "$FEED_DIR" || exit 1

fetch() { # <outfile> <url>
  curl -sSL --max-time 30 -A "Mozilla/5.0" -o "$1" "$2" 2>/dev/null || echo "FAILED: $1"
}

fetch cisa-kev.json          "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" &
fetch msrc-alt.xml           "https://api.msrc.microsoft.com/update-guide/rss" &
fetch ms-security-blog.xml   "https://www.microsoft.com/security/blog/feed/" &
fetch aws-sec.xml            "https://aws.amazon.com/blogs/security/feed/" &
fetch bleepingcomputer.xml   "https://www.bleepingcomputer.com/feed/" &
fetch thn.xml                "https://feeds.feedburner.com/TheHackersNews" &
fetch securityweek.xml       "https://www.securityweek.com/feed/" &
fetch therecord.xml          "https://therecord.media/feed/" &
fetch darkreading.xml        "https://www.darkreading.com/rss.xml" &
fetch cyberscoop.xml         "https://cyberscoop.com/feed/" &
fetch unit42.xml             "https://unit42.paloaltonetworks.com/feed/" &
fetch talos.xml              "https://feeds.feedburner.com/feedburner/Talos" &
fetch wiz.xml                "https://www.wiz.io/blog/rss.xml" &
fetch rapid7.xml             "https://www.rapid7.com/blog/rss/" &
fetch krebs.xml              "https://krebsonsecurity.com/feed/" &
wait

echo "Downloaded:"
ls -la | awk 'NR>1 {print $5, $9}'
