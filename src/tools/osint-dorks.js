import { defineTool } from "../registry.js";
import { truncate } from "../lib/util.js";

function esc(s) {
  return String(s || "").replace(/"/g, "").trim();
}

function buildGoogleDorks(t, org) {
  const d = t;
  const cats = {
    exposed_files: [
      `site:${d} ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx OR ext:ppt OR ext:pptx`,
      `site:${d} ext:sql OR ext:db OR ext:sqlite OR ext:mdb OR ext:bak OR ext:old OR ext:backup`,
      `site:${d} ext:env OR ext:ini OR ext:cfg OR ext:conf OR ext:config OR ext:yml OR ext:yaml`,
      `site:${d} ext:log OR ext:txt OR ext:csv OR ext:xml OR ext:json`,
      `site:${d} ext:zip OR ext:rar OR ext:7z OR ext:tar OR ext:gz OR ext:tgz`,
      `site:${d} intitle:"index of"`,
      `site:${d} intitle:"index of" "parent directory"`,
      `site:${d} inurl:backup OR inurl:backups OR inurl:old OR inurl:bak`,
    ],
    credentials: [
      `site:${d} intext:password OR intext:passwd OR intext:pwd OR intext:passwort`,
      `site:${d} intext:"api_key" OR intext:"apikey" OR intext:"api key" OR intext:"api_secret"`,
      `site:${d} intext:"BEGIN RSA PRIVATE KEY" OR intext:"BEGIN OPENSSH PRIVATE KEY" OR intext:"BEGIN PRIVATE KEY"`,
      `site:${d} intext:"client_secret" OR intext:"access_token" OR intext:"auth_token" OR intext:"refresh_token"`,
      `site:${d} intext:"AKIA" OR intext:"ASIA" OR intext:"aws_secret_access_key"`,
      `site:${d} intext:"xoxb-" OR intext:"xoxp-" OR intext:"ghp_" OR intext:"sk_live_" OR intext:"AIza"`,
      `site:${d} intext:"DB_PASSWORD" OR intext:"DATABASE_URL" OR intext:"MYSQL_ROOT_PASSWORD"`,
      `"${d}" "password" filetype:xls OR filetype:csv OR filetype:txt OR filetype:pdf`,
    ],
    login_panels: [
      `site:${d} inurl:login OR inurl:signin OR inurl:sign-in OR inurl:auth OR inurl:sso OR inurl:oauth`,
      `site:${d} inurl:admin OR inurl:administrator OR inurl:adminpanel OR inurl:admin/login`,
      `site:${d} inurl:dashboard OR inurl:portal OR inurl:cpanel OR inurl:webmail OR inurl:phpmyadmin`,
      `site:${d} inurl:wp-admin OR inurl:wp-login.php OR inurl:xmlrpc.php`,
      `site:${d} intitle:"login" OR intitle:"sign in" OR intitle:"admin" OR intitle:"dashboard"`,
      `site:${d} inurl:jenkins OR inurl:grafana OR inurl:kibana OR inurl:swagger OR inurl:api-docs`,
      `site:${d} inurl:actuator OR inurl:console OR inurl:manager/html OR inurl:_debug`,
    ],
    infrastructure: [
      `site:${d} inurl:phpinfo.php OR inurl:info.php OR inurl:server-status OR inurl:server-info`,
      `site:${d} inurl:.git OR inurl:.svn OR inurl:.env OR inurl:.DS_Store OR inurl:wp-config.php.bak`,
      `site:${d} intitle:"Dashboard" OR intitle:"Kibana" OR intitle:"Grafana" OR intitle:"Prometheus"`,
      `site:${d} inurl:swagger-ui OR inurl:v2/api-docs OR inurl:v3/api-docs OR inurl:graphql`,
      `site:${d} intext:"Index of /" + "nginx" OR intext:"Apache Server at"`,
      `site:${d} inurl:web.config OR inurl:crossdomain.xml OR inurl:clientaccesspolicy.xml`,
      `site:${d} inurl:jolokia OR inurl:jmx-console OR inurl:invoker OR inurl:struts`,
    ],
    error_leaks: [
      `site:${d} intext:"Fatal error" OR intext:"Warning:" OR intext:"Parse error" OR intext:"Uncaught exception"`,
      `site:${d} intext:"Stack trace" OR intext:"SQL syntax" OR intext:"ORA-" OR intext:"mysql_fetch"`,
      `site:${d} intext:"Index of /" OR intext:"directory listing" OR intext:"Directory Listing Denied"`,
      `site:${d} intext:"phpMyAdmin" OR intext:"SQLSTATE" OR intext:"ODBC" OR intext:"JDBC"`,
    ],
    documents: [
      `site:${d} "confidential" OR "internal use only" OR "do not distribute" OR "proprietary"`,
      `site:${d} filetype:pdf "password" OR "credentials" OR "vpn" OR "network diagram"`,
      `site:${d} ext:pdf OR ext:docx "employee" OR "handbook" OR "org chart" OR "policy"`,
      `site:${d} intext:"@${d}" email OR contact OR directory`,
      `site:${d} ext:xlsx OR ext:csv OR ext:xls "email" OR "phone" OR "salary" OR "customer"`,
    ],
    code_and_dev: [
      `"${d}" site:github.com OR site:gitlab.com OR site:bitbucket.org`,
      `"${d}" site:github.com "password" OR "secret" OR "api_key" OR "token"`,
      `"${d}" site:pastebin.com OR site:paste.ee OR site:rentry.co OR site:ghostbin.com`,
      `"${d}" site:trello.com OR site:notion.site OR site:atlassian.net OR site:jira.com`,
      `"${d}" site:stackoverflow.com OR site:stackexchange.com OR site:reddit.com`,
      `"${d}" site:docs.google.com OR site:drive.google.com OR site:sheets.google.com`,
      `"${d}" "internal" site:github.com OR site:gitlab.com "README"`,
    ],
    email_and_people: [
      `site:${d} intext:"@${d}"`,
      `"@${d}" site:linkedin.com OR site:twitter.com OR site:x.com OR site:facebook.com`,
      `"@${d}" filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:pdf`,
      `"${org || d}" ("email" OR "mail") "@${d}"`,
      `"@${d}" "password" OR "leaked" OR "breach" OR "combo"`,
    ],
    cloud_and_buckets: [
      `site:s3.amazonaws.com "${d}"`,
      `site:storage.googleapis.com "${d}"`,
      `site:blob.core.windows.net "${d}"`,
      `site:digitaloceanspaces.com "${d}"`,
      `site:cloudfront.net "${d}"`,
      `intext:"${d}" "s3.amazonaws.com" OR "amazonaws.com"`,
      `"${org || d}" "bucket" OR "s3" OR "azure" OR "storage account"`,
    ],
    subdomains_and_urls: [
      `site:*.${d} -www`,
      `site:${d} -inurl:www inurl:dev OR inurl:staging OR inurl:test OR inurl:uat OR inurl:prod`,
      `site:${d} inurl:api OR inurl:api/v1 OR inurl:api/v2 OR inurl:rest OR inurl:soap OR inurl:wsdl`,
      `site:${d} inurl:redirect OR inurl:return OR inurl:next OR inurl:url OR inurl:callback`,
      `site:${d} inurl:view OR inurl:file OR inurl:download OR inurl:get OR inurl:page`,
    ],
    cctv_and_iot: [
      `inurl:"/view/view.shtml?id=" "${d}"`,
      `intitle:"Live View / - AXIS" OR intitle:"Network Camera" OR intitle:"WebcamXP" "${d}"`,
      `inurl:webcam OR inurl:camera OR inurl:mjpg OR inurl:mjpeg "${d}"`,
      `inurl:rtsp "${d}" OR intext:"rtsp://" "${d}"`,
    ],
  };
  return cats;
}

function buildAltDorks(t, org) {
  const site = (s) => encodeURIComponent(s);
  const googleUrl = (q) => `https://www.google.com/search?q=${site(q)}`;
  const bingUrl = (q) => `https://www.bing.com/search?q=${site(q)}`;
  const ddgUrl = (q) => `https://html.duckduckgo.com/html/?q=${site(q)}`;
  const githubUrl = (q) => `https://github.com/search?q=${site(q)}&type=code`;
  const shodanUrl = (q) => `https://www.shodan.io/search?query=${site(q)}`;
  const fofaUrl = (q) => `https://fofa.info/result?qbase64=${Buffer.from(q).toString("base64")}`;
  const githubDorks = [
    { label: "org secrets in Git history", q: `org:${org || t} password OR secret OR token` },
    { label: "domain references in code", q: `"${t}"` },
    { label: "env files in org", q: `org:${org || t} filename:.env` },
    { label: "domain in GitHub files", q: `"${t}" password OR apikey OR token` },
    { label: "email in commits", q: `"@${t}" author-email:true` },
  ];
  const shodanQueries = [
    { label: "org/hostname", q: `hostname:${t}` },
    { label: "TLS cert subject/issuer", q: `ssl:"${t}"` },
    { label: "http title", q: `http.title:"${org || t}"` },
    { label: "http favicon hash + host", q: `http.favicon.hash:${t}` },
    { label: "open webcams", q: `hostname:${t} "Server: yawcam" OR "webcamXP" OR "Network Camera"` },
    { label: "exposed env/config", q: `hostname:${t} http.title:"Index of /"` },
    { label: "RDP/VNC", q: `hostname:${t} port:3389 OR port:5900` },
    { label: "elasticsearch", q: `hostname:${t} port:9200 product:"Elastic"` },
  ];
  const censysQueries = [
    { label: "certificates", q: `names: ${t}` },
    { label: "hosts", q: `services.tls.certificates.leaf_data.subject.common_name: ${t}` },
    { label: "web hosts", q: `same_service.http.response.headers.location: ${t}` },
  ];
  const fofaQueries = [
    { label: "domain", q: `domain="${t}"` },
    { label: "cert", q: `cert="${t}"` },
    { label: "host + language", q: `host="${t}" && protocol=="http"` },
    { label: "icon hash", q: `host="${t}" && icon_hash!=""` },
  ];
  const zoomeyeQueries = [
    { label: "domain", q: `site:${t}` },
    { label: "cert", q: `ssl:"${t}"` },
    { label: "hostname", q: `hostname:"${t}"` },
  ];
  return {
    github: githubDorks.map((x) => ({ ...x, url: githubUrl(x.q) })),
    shodan: shodanQueries.map((x) => ({ ...x, url: shodanUrl(x.q) })),
    censys: censysQueries,
    fofa: fofaQueries.map((x) => ({ ...x, url: fofaUrl(x.q) })),
    zoomeye: zoomeyeQueries,
    search_urls: { google: googleUrl, bing: bingUrl, duckduckgo: ddgUrl, github: githubUrl, shodan: shodanUrl },
  };
}

defineTool({
  id: "dork_generator",
  label: "Dork generator (Google/GitHub/Shodan/Fofa)",
  group: "intel",
  brief: "Generate categorized search dorks for a domain/org: exposed files, credentials, login panels, infra, code leaks, cloud buckets, people, IoT + GitHub/Shodan/Censys/Fofa/ZoomEye queries with clickable URLs.",
  description:
    "Build a ready-to-use OSINT dork pack from a domain or organization name. Categories for Google/Bing/DuckDuckGo: exposed_files (pdf/doc/sql/env/log/zip/backups/'index of'), credentials (passwords, api keys, private keys, AWS/Slack/GitHub/Stripe/Google keys, DB creds), login_panels (login/admin/portal/wp-admin/jenkins/grafana/swagger/actuator), infrastructure (phpinfo, .git/.env, kibana, swagger, graphite, jolokia), error_leaks, documents (confidential, pdf passwords, org charts), code_and_dev (GitHub/GitLab/Pastebin/Trello/Notion/StackOverflow/Google Docs), email_and_people, cloud_and_buckets (S3/GCS/Azure/DigitalOcean/CloudFront), subdomains_and_urls, cctv_and_iot. Also emits platform-specific queries for GitHub code search, Shodan (hostname, ssl, http.title, port:3389/5900/9200, webcams), Censys, Fofa (base64-url), ZoomEye, plus Google/Bing/DDG/GitHub/Shodan search URLs. Select `categories` (comma separated) or `platform` (google, github, shodan, censys, fofa, zoomeye, all) to narrow output.",
  parameters: {
    type: "object",
    properties: {
      target: { type: "string", description: "Domain, organization name, email domain or person/brand keyword" },
      org: { type: "string", description: "Optional organization/company name (defaults to target)" },
      platform: { type: "string", enum: ["all", "google", "github", "shodan", "censys", "fofa", "zoomeye"], description: "Which platform query set to build (default all)" },
      categories: { type: "string", description: "Optional comma-separated Google dork categories to include (e.g. credentials,exposed_files)" },
    },
    required: ["target"],
  },
  timeoutMs: 10000,
  async execute(args) {
    const target = esc(args.target).toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/^www\./, "");
    if (!target) throw new Error("target is required");
    const org = esc(args.org) || target.split(".")[0];
    const platform = String(args.platform || "all").toLowerCase();
    const out = { target, org, platform, note: "Use generated queries for authorized reconnaissance. Google/Bing may captcha automated queries — paste URLs in a browser or use web_search tool." };
    const googleCats = buildGoogleDorks(target, org);
    if (platform === "all" || platform === "google") {
      const wanted = args.categories ? String(args.categories).split(/[,\s]+/).map((s) => s.trim()).filter(Boolean) : Object.keys(googleCats);
      const selected = {};
      let count = 0;
      for (const cat of wanted) {
        if (!googleCats[cat]) continue;
        selected[cat] = googleCats[cat].map((query) => ({ query, google_url: `https://www.google.com/search?q=${encodeURIComponent(query)}`, bing_url: `https://www.bing.com/search?q=${encodeURIComponent(query)}`, duckduckgo_url: `https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}` }));
        count += selected[cat].length;
      }
      out.google_dork_count = count;
      out.google_dorks = selected;
    }
    const alt = buildAltDorks(target, org);
    if (platform === "github" || platform === "all") out.github_queries = alt.github;
    if (platform === "shodan" || platform === "all") out.shodan_queries = alt.shodan;
    if (platform === "censys" || platform === "all") out.censys_queries = alt.censys;
    if (platform === "fofa" || platform === "all") out.fofa_queries = alt.fofa;
    if (platform === "zoomeye" || platform === "all") out.zoomeye_queries = alt.zoomeye;
    out.platforms = ["google", "bing", "duckduckgo", "github", "shodan", "censys", "fofa", "zoomeye"];
    return out;
  },
});
