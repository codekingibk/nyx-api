// Prexzy APIs — Artificial Intelligence endpoint catalog (92 endpoints, https://prexzyapis.com).
// Generated from https://prexzyapis.com/endpoints + live PONG/capability tests (2026-12-29).
// Fields: path, name, desc, kind (chat|image|image-edit|video|code|special|utility|unknown),
// param (query parameter that carries the prompt), params (all query params), verified (last test).
export const PREXZY_BASE_URL = "https://prexzyapis.com";
export const PREXZY_AI_ENDPOINTS = [
 {
  "path": "/ai/aichat-voiceai",
  "name": "AI Chat VoiceAI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 7954
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/aichat-zag",
  "name": "AI Chat Zag",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 5316
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/dream",
  "name": "AI Dream Interpreter",
  "desc": "AI dream interpretation",
  "kind": "special",
  "param": "",
  "params": [
   "dream"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 3793
  },
  "sample": ""
 },
 {
  "path": "/ai/ai-seek",
  "name": "AI Seek",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 21076
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/aitoolbox",
  "name": "AI Toolbox",
  "desc": "AI writing and image tools",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt",
   "tool"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 11237
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/aiwithnorestrictions",
  "name": "AI With No Restrictions",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 0,
   "ms": 75019
  },
  "sample": ""
 },
 {
  "path": "/ai/aiwriter-chat",
  "name": "AI Writer Chat",
  "desc": "GPT-4o mini AI",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 21058
  },
  "sample": ""
 },
 {
  "path": "/ai/aiwriter-models",
  "name": "AI Writer Models",
  "desc": "Available AI models",
  "kind": "utility",
  "param": "",
  "params": [],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 21086
  },
  "sample": "[{\"name\":\"GPT-4o\",\"code\":\"gpt-4o\",\"description\":\"The fastest and most capable GP"
 },
 {
  "path": "/ai/aimelody",
  "name": "AiMelody",
  "desc": "AI lyrics and song prompts",
  "kind": "special",
  "param": "prompt",
  "params": [
   "mode",
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 7542
  },
  "sample": ""
 },
 {
  "path": "/ai/aiserv",
  "name": "AiServ AI",
  "desc": "GPT-5 AI",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 47197
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/aiw3",
  "name": "AIW3 Chat",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 15387
  },
  "sample": ""
 },
 {
  "path": "/ai/animekill",
  "name": "AnimeKill AI",
  "desc": "Image to anime",
  "kind": "image-edit",
  "param": "image",
  "params": [
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 12227
  },
  "sample": ""
 },
 {
  "path": "/ai/appzoneai",
  "name": "AppZone AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 9825
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/ark",
  "name": "Ark AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 7762
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/artly",
  "name": "Artly",
  "desc": "Generate image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 16468
  },
  "sample": ""
 },
 {
  "path": "/ai/askgpt5",
  "name": "AskGPT5 AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt",
   "media"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 43680
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/asynt-ai",
  "name": "Asynt AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 9600
  },
  "sample": ""
 },
 {
  "path": "/ai/atomesus",
  "name": "Atomesus",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 7685
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/bookwitch",
  "name": "BookWitch",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 5588
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/cartoon",
  "name": "Cartoona AI",
  "desc": "Image to anime",
  "kind": "image-edit",
  "param": "imageurl",
  "params": [
   "imageurl"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 10039
  },
  "sample": ""
 },
 {
  "path": "/ai/ch",
  "name": "Chat AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "q",
  "params": [
   "q"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 6530
  },
  "sample": ""
 },
 {
  "path": "/ai/chat-bot",
  "name": "Chat Bot",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 429,
   "ms": 4948
  },
  "sample": ""
 },
 {
  "path": "/ai/charart",
  "name": "ChatArt AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 11894
  },
  "sample": ""
 },
 {
  "path": "/ai/chatbot",
  "name": "ChatBot App",
  "desc": "AI chat",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": false,
   "status": 200,
   "ms": 36656
  },
  "sample": ""
 },
 {
  "path": "/ai/chatbotai",
  "name": "ChatbotAI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 10250
  },
  "sample": ""
 },
 {
  "path": "/ai/chatbotx",
  "name": "ChatbotX",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 25401
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/chatday",
  "name": "Chatday",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 36380
  },
  "sample": ""
 },
 {
  "path": "/ai/chattide",
  "name": "Chattide",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 26810
  },
  "sample": ""
 },
 {
  "path": "/ai/concise",
  "name": "Concise AI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 6896
  },
  "sample": "3"
 },
 {
  "path": "/ai/convertcode",
  "name": "Convert Code",
  "desc": "AI code conversion",
  "kind": "code",
  "param": "code",
  "params": [
   "code",
   "target"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 11124
  },
  "sample": ""
 },
 {
  "path": "/ai/dataplazma",
  "name": "Dataplazma",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 9704
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/deepseek-v4-flash",
  "name": "DeepSeek V4 Flash",
  "desc": "DeepSeek V4 Flash AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 20851
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/deepseek-v4-1-flash",
  "name": "DeepSeek V4.1 Flash",
  "desc": "DeepSeek V4.1 Flash AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 35226
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/deepseek-v4-1-flash-1017",
  "name": "DeepSeek V4.1 Flash 1017",
  "desc": "DeepSeek V4.1 Flash 1017 AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 19471
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/deloris",
  "name": "Deloris",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 16869
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/detectbugs",
  "name": "Detect Bugs",
  "desc": "AI bug fixes",
  "kind": "code",
  "param": "code",
  "params": [
   "code"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 15796
  },
  "sample": ""
 },
 {
  "path": "/ai/dola",
  "name": "Dola AI Chat",
  "desc": "Dola AI Chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 23389
  },
  "sample": ""
 },
 {
  "path": "/ai/easyai",
  "name": "EasyAI",
  "desc": "Generate image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 21773
  },
  "sample": ""
 },
 {
  "path": "/ai/explaincode",
  "name": "Explain Code",
  "desc": "AI code explanations",
  "kind": "code",
  "param": "code",
  "params": [
   "code"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 17696
  },
  "sample": ""
 },
 {
  "path": "/ai/ezimgeditor",
  "name": "EzImgEditor",
  "desc": "Generate image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 16516
  },
  "sample": ""
 },
 {
  "path": "/ai/feelbetterbot",
  "name": "FeelBetterBot",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 17193
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/flippedchat",
  "name": "Flipped Chat",
  "desc": "AI character chat",
  "kind": "special",
  "param": "prompt",
  "params": [
   "action",
   "query",
   "prompt",
   "botId"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 14256
  },
  "sample": ""
 },
 {
  "path": "/ai/fotor",
  "name": "Fotor",
  "desc": "Generate image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 36096
  },
  "sample": ""
 },
 {
  "path": "/ai/gemma-4-31b",
  "name": "Gemma 4 31B",
  "desc": "Gemma 4 31B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 13319
  },
  "sample": ""
 },
 {
  "path": "/ai/genimage",
  "name": "GenImage AI",
  "desc": "Text to image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt",
   "width",
   "height"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 33236
  },
  "sample": "Image generated successfully"
 },
 {
  "path": "/ai/glm-5-3",
  "name": "GLM 5.3",
  "desc": "GLM 5.3 AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 9668
  },
  "sample": ""
 },
 {
  "path": "/ai/glm-5-3-flash",
  "name": "GLM 5.3 Flash",
  "desc": "GLM 5.3 Flash AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 7536
  },
  "sample": ""
 },
 {
  "path": "/ai/gemini",
  "name": "Google Gemini",
  "desc": "Gemini AI",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 9641
  },
  "sample": ""
 },
 {
  "path": "/ai/hapgeta-video",
  "name": "Hapgeta Video",
  "desc": "Text and image to video",
  "kind": "video",
  "param": "prompt",
  "params": [
   "prompt",
   "image",
   "image2",
   "duration",
   "ratio",
   "audio"
  ],
  "verified": {
   "ok": false,
   "status": 0,
   "ms": 75004
  },
  "sample": ""
 },
 {
  "path": "/ai/imgtoimg",
  "name": "Image to Image",
  "desc": "AI image editing",
  "kind": "image-edit",
  "param": "image",
  "params": [
   "image",
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 7184
  },
  "sample": ""
 },
 {
  "path": "/ai/jemini",
  "name": "Jemini",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 5379
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/koala",
  "name": "Koala",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 4077
  },
  "sample": ""
 },
 {
  "path": "/ai/laguna-xs-2-1",
  "name": "Laguna XS 2.1",
  "desc": "Laguna XS 2.1 AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 8130
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/liner",
  "name": "Liner",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 7849
  },
  "sample": ""
 },
 {
  "path": "/ai/makeform",
  "name": "MakeForm",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 3856
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/mathful",
  "name": "Mathful",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 16115
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/getmerlin",
  "name": "Merlin",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 19997
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/mimo-v2-6-flash",
  "name": "MiMo V2.6 Flash",
  "desc": "MiMo V2.6 Flash AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 36482
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/minicpm-v-4-7-1b",
  "name": "MiniCPM V 4.7 1B",
  "desc": "MiniCPM V 4.7 1B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 30630
  },
  "sample": ""
 },
 {
  "path": "/ai/minicpm-v-4-7-35b-a3b",
  "name": "MiniCPM V 4.7 35B A3B",
  "desc": "MiniCPM V 4.7 35B A3B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 30632
  },
  "sample": ""
 },
 {
  "path": "/ai/minicpm5-2b",
  "name": "MiniCPM5 2B",
  "desc": "MiniCPM5 2B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 23560
  },
  "sample": ""
 },
 {
  "path": "/ai/minimax-m3-1-flash",
  "name": "MiniMax M3.1 Flash",
  "desc": "MiniMax M3.1 Flash AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 0,
   "ms": 75011
  },
  "sample": ""
 },
 {
  "path": "/ai/mistral-large-4-1t-a52b",
  "name": "Mistral Large 4 1T A52B",
  "desc": "Mistral Large 4 1T A52B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 877
  },
  "sample": ""
 },
 {
  "path": "/ai/muslimai",
  "name": "MuslimAI",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 8372
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/nemotron-3-nano-omni-30b-a3b-reasoning",
  "name": "Nemotron 3 Nano Omni 30B A3B",
  "desc": "Nemotron 3 Nano Omni 30B A3B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 2434
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/nemotron-3-ultra-550b-a55b",
  "name": "Nemotron 3 Ultra 550B A55B",
  "desc": "Nemotron 3 Ultra 550B A55B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 1659
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/nemotron-3-5-bolt-e4b",
  "name": "Nemotron 3.5 Bolt E4B",
  "desc": "Nemotron 3.5 Bolt E4B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 0,
   "ms": 75054
  },
  "sample": ""
 },
 {
  "path": "/ai/nemotron-3-5-lightning-30b-a3b",
  "name": "Nemotron 3.5 Lightning 30B A3B",
  "desc": "Nemotron 3.5 Lightning 30B A3B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 15706
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/nemotron-3-5-super-vl-120b-a12b",
  "name": "Nemotron 3.5 Super VL 120B A12B",
  "desc": "Nemotron 3.5 Super VL 120B A12B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 12219
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/notrack",
  "name": "NoTrack",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 429,
   "ms": 20007
  },
  "sample": ""
 },
 {
  "path": "/ai/oiihub",
  "name": "OiiHub",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 10824
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/openindex",
  "name": "OpenIndex",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 10481
  },
  "sample": ""
 },
 {
  "path": "/ai/photoflux-video",
  "name": "PhotoFlux Video",
  "desc": "Image to video",
  "kind": "video",
  "param": "prompt",
  "params": [
   "prompt",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 9090
  },
  "sample": ""
 },
 {
  "path": "/ai/powerbrain",
  "name": "PowerBrain",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 7172
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/product-chat",
  "name": "Product Chat",
  "desc": "AI product chat",
  "kind": "special",
  "param": "prompt",
  "params": [
   "prompt",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 5229
  },
  "sample": ""
 },
 {
  "path": "/ai/product-identify",
  "name": "Product Identifier",
  "desc": "AI product identification",
  "kind": "special",
  "param": "",
  "params": [
   "titles"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 6828
  },
  "sample": ""
 },
 {
  "path": "/ai/product-insights",
  "name": "Product Insights",
  "desc": "AI product insights",
  "kind": "special",
  "param": "image",
  "params": [
   "image",
   "mode",
   "country"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 2577
  },
  "sample": ""
 },
 {
  "path": "/ai/prompttocode",
  "name": "Prompt to Code",
  "desc": "AI code generation",
  "kind": "code",
  "param": "prompt",
  "params": [
   "prompt",
   "language"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 4128
  },
  "sample": ""
 },
 {
  "path": "/ai/qwen3-8-27b",
  "name": "Qwen 3.8 27B",
  "desc": "Qwen 3.8 27B AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 503,
   "ms": 1277
  },
  "sample": ""
 },
 {
  "path": "/ai/roleplay",
  "name": "Roleplay AI",
  "desc": "AI roleplay chat",
  "kind": "special",
  "param": "prompt",
  "params": [
   "prompt",
   "character_id"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 3160
  },
  "sample": ""
 },
 {
  "path": "/ai/roleplay-characters",
  "name": "Roleplay Characters",
  "desc": "AI character search",
  "kind": "special",
  "param": "",
  "params": [
   "query",
   "page"
  ],
  "verified": {
   "ok": false,
   "status": 502,
   "ms": 2902
  },
  "sample": ""
 },
 {
  "path": "/ai/rudi-animuz",
  "name": "Rudi",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 504,
   "ms": 46814
  },
  "sample": ""
 },
 {
  "path": "/ai/shopping-search",
  "name": "Shopping Search",
  "desc": "AI shopping search",
  "kind": "special",
  "param": "",
  "params": [
   "query",
   "country"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 4331
  },
  "sample": ""
 },
 {
  "path": "/ai/step-5-preview",
  "name": "Step 5 Preview",
  "desc": "Step 5 Preview AI",
  "kind": "chat",
  "param": "text",
  "params": [
   "text",
   "image"
  ],
  "verified": {
   "ok": false,
   "status": 0,
   "ms": 75035
  },
  "sample": ""
 },
 {
  "path": "/ai/advanced",
  "name": "Story AI Advanced",
  "desc": "AI story generation",
  "kind": "special",
  "param": "text",
  "params": [
   "text",
   "mode",
   "length"
  ],
  "verified": {
   "ok": false,
   "status": 500,
   "ms": 2073
  },
  "sample": ""
 },
 {
  "path": "/ai/quick",
  "name": "Story AI Quick",
  "desc": "AI short stories",
  "kind": "special",
  "param": "text",
  "params": [
   "text"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 11933
  },
  "sample": ""
 },
 {
  "path": "/ai/chatpro",
  "name": "Swift AI Chat",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 5153
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/chatpro-image",
  "name": "Swift Image AI",
  "desc": "Text to image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 9206
  },
  "sample": ""
 },
 {
  "path": "/ai/toonme",
  "name": "ToonMe",
  "desc": "Generate image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 26079
  },
  "sample": ""
 },
 {
  "path": "/ai/udesire",
  "name": "UDesire",
  "desc": "AI chat",
  "kind": "chat",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": true,
   "status": 200,
   "ms": 24100
  },
  "sample": "PONG"
 },
 {
  "path": "/ai/visual-search",
  "name": "Visual Search",
  "desc": "AI product search",
  "kind": "special",
  "param": "image",
  "params": [
   "image",
   "country"
  ],
  "verified": {
   "ok": false,
   "status": 400,
   "ms": 2258
  },
  "sample": ""
 },
 {
  "path": "/ai/zimage",
  "name": "ZImage",
  "desc": "Generate image",
  "kind": "image",
  "param": "prompt",
  "params": [
   "prompt"
  ],
  "verified": {
   "ok": false,
   "status": 429,
   "ms": 4358
  },
  "sample": ""
 }
];
export const PREXZY_AI_COUNT = PREXZY_AI_ENDPOINTS.length;
