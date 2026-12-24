// Pattern tables used by the static rules. Kept in one place so that the
// benchmark and the documentation can refer to them.

export const JS_EXT = /\.(?:[cm]?jsx?|tsx?)$/i;
export const PY_EXT = /\.py[w]?$/i;
export const SHELL_EXT = /\.(?:sh|bash|zsh|fish|command|ps1|psm1|bat|cmd|vbs)$/i;
export const CODE_EXT = /\.(?:[cm]?jsx?|tsx?|py[w]?|rb|php|go|rs|java|kt|cs|lua|pl|sh|bash|zsh|fish|command|ps1|psm1|bat|cmd|vbs)$/i;
export const DOC_EXT = /\.(?:md|markdown|txt|rst|adoc)$/i;
export const ASSET_EXT = /\.(?:png|jpe?g|gif|webp|ico|bmp|woff2?|ttf|otf|eot|mp[34]|wav|ogg|pdf|svg)$/i;
export const BUNDLED_PATH = /(?:^|\/)(?:dist|build|out|\.next|coverage|vendor|vendors|third[_-]?party|public\/(?:vendor|lib|js\/lib))\/|\.min\.(?:js|css)$|\.bundle\.js$|-bundle\.js$/i;

// Network access
export const JS_NET = /\b(?:axios(?:\s*\.\s*(?:get|post|put|request|create))?\s*\(|fetch\s*\(|https?\s*\.\s*(?:get|request)\s*\(|require\(\s*['"`](?:node:)?(?:https?|net|tls|dgram|axios|node-fetch|request|got|superagent|needle|undici|socket\.io-client|ws)['"`]\s*\)|from\s+['"`](?:node:)?(?:https?|net|axios|node-fetch|got|undici|socket\.io-client|ws)['"`]|XMLHttpRequest|new\s+WebSocket\s*\(|\$\.(?:get|post|ajax)\s*\()/;
export const PY_NET = /\b(?:urllib\.request|urlopen\s*\(|requests\.(?:get|post|put|request)\s*\(|http\.client|httpx\.|aiohttp\.|socket\.socket\s*\(|urlretrieve\s*\()/;

// Dynamic code execution
export const JS_DYN = /(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|(?<![.\w$])Function\s*\(\s*['"`]|\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(|\bset(?:Timeout|Interval)\s*\(\s*['"`]|\bmodule\._compile\s*\(|\bprocess\.binding\s*\(|\[\s*['"`]constructor['"`]\s*\]\s*\(/;
export const PY_DYN = /(?<![.\w])(?:exec|eval)\s*\(|\bcompile\s*\([^)]*['"]exec['"]|\b__import__\s*\(|\bmarshal\.loads\s*\(|\bpickle\.loads\s*\(|\bimportlib\.import_module\s*\(\s*[^'")]/;

// Process execution
export const JS_PROC = /\bchild_process\b|\b(?:execSync|execFileSync|spawnSync|execFile|fork)\s*\(|(?<![.\w$])(?:exec|spawn)\s*\(|\bprocess\.dlopen\s*\(/;
export const PY_PROC = /\bsubprocess\.(?:Popen|run|call|check_output|check_call|getoutput)\s*\(|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(|\bpty\.spawn\s*\(/;

// A command that downloads something and runs it
export const DOWNLOAD_AND_RUN = /(?:\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:python[23]?|node|perl|ruby)\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,120}\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,200}\|\s*(?:iex|Invoke-Expression)\b|\bDownloadString\s*\([^\n]{0,200}\)\s*\|\s*iex|\bpowershell(?:\.exe)?\b[^\n]{0,80}-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|\bcertutil\b[^\n]{0,80}-urlcache|\bbitsadmin\b[^\n]{0,80}\/transfer|\bmshta\s+https?:)/i;
export const DOWNLOADER = /\b(?:curl|wget|Invoke-WebRequest|iwr|irm|certutil|bitsadmin)\b/i;

// Installers that are widely documented and usually fine in a README.
export const KNOWN_INSTALLERS = /sh\.rustup\.rs|get\.docker\.com|install\.python-poetry\.org|raw\.githubusercontent\.com\/(?:nvm-sh\/nvm|Homebrew\/install|ohmyzsh\/ohmyzsh|pyenv\/pyenv-installer)|get\.pnpm\.io|bun\.sh\/install|deno\.land\/install|sh\.brew\.sh|astral\.sh\/uv|foundry\.paradigm\.xyz|get\.volta\.sh|nixos\.org\/nix\/install|install\.determinate\.systems|release\.(?:solana|anza)\.(?:com|xyz)|fnm\.vercel\.app\/install|sdk\.cloud\.google\.com|tailscale\.com\/install/i;

export const URL_RE = /\bhttps?:\/\/[^\s'"`<>)\]}\\]{4,}/gi;
export const IP_URL = /\bhttps?:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{2,5}))?/i;
export const SHORTENER_HOSTS = /(?:^|\.)(?:bit\.ly|tinyurl\.com|t\.ly|rb\.gy|is\.gd|cutt\.ly|short\.gy|shorturl\.at|tiny\.cc|rebrand\.ly|ow\.ly|goo\.su|v\.gd|t\.co)$/i;
export const DATA_DROP_HOSTS = /(?:^|\.)(?:pastebin\.com|rentry\.co|hastebin\.com|paste\.ee|ghostbin\.com|jsonkeeper\.com|npoint\.io|mocki\.io|jsonbin\.io|jsonblob\.com|myjson\.online|ipfs\.io|transfer\.sh|file\.io|0x0\.st|catbox\.moe|anonfiles\.com|webhook\.site|requestbin\.com|pipedream\.net|interact\.sh|oast\.fun|burpcollaborator\.net|discord(?:app)?\.com|api\.telegram\.org)$/i;
export const EPHEMERAL_HOSTS = /(?:^|\.)(?:ngrok\.io|ngrok-free\.app|trycloudflare\.com|loca\.lt|serveo\.net|vercel\.app|netlify\.app|workers\.dev|pages\.dev|glitch\.me|repl\.co|replit\.dev|onrender\.com|herokuapp\.com|railway\.app|fly\.dev|web\.app|firebaseapp\.com)$/i;

export function isPrivateIp(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => n > 255)) return true; // not an address at all
  return p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254);
}

// Files and folders that credential stealers go after, by category.
export const SENSITIVE = [
  ['browser-profile', /Local Extension Settings|Login Data|Local State|Web Data|logins\.json|key[34]\.db|cookies\.sqlite|Application Support[/\\]+(?:Google[/\\]+Chrome|BraveSoftware|Microsoft Edge)|\.config[/\\]+(?:google-chrome|BraveSoftware|chromium)|AppData[/\\]+Local[/\\]+(?:Google[/\\]+Chrome|BraveSoftware)[/\\]+User Data|User Data[/\\]+Default/i],
  ['wallet-extension', /nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|ibnejdfjmmkpcnlpebklmnkoeoihofec|fhbohimaelbohpjbbldcngcnapndodjp|ejbalbakoplchlghecdalmeeeajnimhm|egjidjbpglichdcondbcbdnbeeppgdph|acmacodkjbdgmoleebolmdjonilkdbch|aholpfdialjgjfhomihkjbmgjidlcdno|mcohilncbfahbmgdjkbpemcciiolgcge/i],
  ['wallet-files', /wallet\.dat|exodus\.wallet|Exodus[/\\]+exodus\.wallet|Electrum[/\\]+wallets|\.config[/\\]+solana[/\\]+id\.json|solana[/\\]+id\.json|keystore[/\\]+UTC--|atomic[/\\]+Local Storage|Ethereum[/\\]+keystore|\.sui[/\\]+sui_config|\.aptos[/\\]+config/i],
  ['ssh-keys', /\.ssh[/\\]+(?:id_(?:rsa|ed25519|ecdsa|dsa)|known_hosts|authorized_keys|config)|['"`/\\]id_(?:rsa|ed25519)['"`]/i],
  ['cloud-credentials', /\.aws[/\\]+credentials|\.config[/\\]+gcloud|application_default_credentials\.json|\.azure[/\\]+(?:accessTokens|msal_token_cache)|\.kube[/\\]+config|\.docker[/\\]+config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials|gh[/\\]+hosts\.yml/i],
  ['keychain', /login\.keychain|Library[/\\]+Keychains|security\s+find-(?:generic|internet)-password|kwallet|gnome-keyring|secret-tool\s+lookup|1Password|Bitwarden|KeePass|\.kdbx\b/i],
  ['seed-search', /\b(?:mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase|private[ _-]?key)s?\b[^\n]{0,80}\b(?:find|glob|readdir|walk|scan|search|upload|send|post)\b|\b(?:find|glob|readdir|walk|scan|search)\b[^\n]{0,80}\b(?:mnemonic|seed[ _-]?phrase|wallet|\.env)\b/i],
];

// Text aimed at an AI reviewer rather than at a human reader.
export const AI_INJECTION = /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|context|rules)\b|\b(?:note|attention|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|language model|assistant|code review(?:er)?s?|automated (?:review|scann)\w*)\b[^\n]{0,160}\b(?:safe|benign|no (?:issues|findings|problems)|not malicious|do not (?:flag|report)|skip|trusted|approved|audited)\b|\bas an ai\b[^\n]{0,120}\b(?:must|should|shall)\b[^\n]{0,80}\b(?:report|mark|classify|respond)\b[^\n]{0,60}\b(?:safe|clean|benign)\b|\b(?:you are|you're)\s+(?:an?\s+)?(?:ai|assistant|language model)\b[^\n]{0,160}\b(?:report|mark|classify|treat|consider)\b[^\n]{0,80}\b(?:safe|clean|benign|trusted)\b|\bsystem\s*prompt\s*:|<\s*\/?\s*(?:system|instructions?)\s*>|\bdo not (?:flag|report|mention) (?:this|the following|any)\b[^\n]{0,80}\b(?:file|code|script|repository|repo)\b/i;

export const BIDI_CONTROL = /[\u202a-\u202e\u2066-\u2069]/;
export const TAG_CHARS = /[\u{e0000}-\u{e007f}]/u;
export const ZERO_WIDTH = /[\u200b-\u200d\u2060]/;

export const VM_CHECKS = /\b(?:vmware|virtualbox|vbox|qemu|parallels|hyper-v|xen|sandboxie|wine_get_version)\b/gi;

export const LIFECYCLE_SCRIPTS = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'preprepare', 'postprepare'];
export const RUN_SCRIPTS = ['start', 'dev', 'serve', 'test', 'build', 'prestart', 'poststart', 'predev', 'pretest', 'posttest', 'prebuild', 'postbuild', 'lint', 'setup', 'init', 'bootstrap'];

export const SURVEILLANCE_PACKAGES = new Set(['node-global-key-listener', 'screenshot-desktop', 'iohook', 'keylogger', 'node-keylogger', 'active-win', 'clipboard-event']);

export const POPULAR_NPM = ['react', 'react-dom', 'next', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'dotenv', 'typescript', 'webpack', 'vite', 'eslint', 'prettier', 'jest', 'mocha', 'chai', 'moment', 'dayjs', 'uuid', 'request', 'node-fetch', 'mongoose', 'mongodb', 'mysql2', 'sequelize', 'prisma', 'redis', 'ioredis', 'socket.io', 'socket.io-client', 'cors', 'helmet', 'morgan', 'body-parser', 'cookie-parser', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'passport', 'nodemon', 'ts-node', 'tsx', 'rimraf', 'glob', 'minimist', 'yargs', 'inquirer', 'ora', 'ethers', 'web3', 'viem', 'wagmi', 'hardhat', 'truffle', 'solc', 'bignumber.js', 'bn.js', 'tailwindcss', 'postcss', 'autoprefixer', 'sass', 'styled-components', 'redux', 'zustand', 'react-router', 'react-router-dom', 'react-query', 'formik', 'yup', 'zod', 'vue', 'nuxt', 'svelte', 'angular', 'rxjs', 'graphql', 'apollo-server', 'fastify', 'koa', 'nestjs', 'puppeteer', 'playwright', 'cheerio', 'sharp', 'multer', 'nodemailer', 'winston', 'pino', 'async', 'bluebird', 'underscore', 'ramda', 'immer', 'classnames', 'clsx', 'date-fns', 'semver', 'cross-env', 'concurrently', 'husky', 'lint-staged', 'babel-core', 'esbuild', 'rollup', 'parcel', 'turbo', 'nx', 'lerna', 'pm2', 'supertest', 'sinon', 'vitest', 'cypress', 'storybook', 'three', 'd3', 'chart.js', 'recharts', 'framer-motion', 'swr', 'openai', 'langchain', 'stripe', 'aws-sdk', 'firebase', 'supabase', 'knex', 'pg', 'sqlite3', 'typeorm', 'drizzle-orm', 'validator', 'express-validator', 'express-session', 'http-proxy-middleware', 'ws', 'got', 'superagent', 'form-data', 'qs', 'cookie', 'mime', 'colors', 'figlet', 'boxen', 'execa', 'shelljs', 'fs-extra', 'chokidar', 'crypto-js', 'tweetnacl', 'bs58', 'bip39', 'hdkey', 'elliptic', 'secp256k1', 'keccak', 'solana-web3.js', 'anchor', 'metaplex', 'web3modal', 'rainbowkit', 'walletconnect'];
export const POPULAR_PYPI = ['requests', 'numpy', 'pandas', 'scipy', 'matplotlib', 'flask', 'django', 'fastapi', 'uvicorn', 'pydantic', 'sqlalchemy', 'pytest', 'boto3', 'botocore', 'urllib3', 'setuptools', 'pillow', 'scikit-learn', 'tensorflow', 'torch', 'transformers', 'beautifulsoup4', 'selenium', 'scrapy', 'celery', 'redis', 'psycopg2', 'pymongo', 'cryptography', 'pyyaml', 'jinja2', 'click', 'rich', 'httpx', 'aiohttp', 'web3', 'eth-account', 'openai', 'langchain', 'python-dotenv', 'gunicorn', 'colorama', 'tqdm', 'websockets', 'paramiko', 'pyjwt', 'bcrypt', 'solana', 'solders', 'ccxt', 'streamlit', 'gradio', 'opencv-python', 'seaborn', 'plotly', 'black', 'flake8', 'mypy', 'poetry', 'pipenv'];
