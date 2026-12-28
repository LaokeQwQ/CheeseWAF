package bot

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"strings"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
)

const behaviorVerifyEndpoint = "/.well-known/cheesewaf/challenge/v1/verify"

type BehaviorPageInput struct {
	Challenge      captcha.BehaviorChallenge
	Nonce          string
	ReturnURL      string
	Method         string
	Locale         string
	AcceptLanguage string
}

type BehaviorPageRenderer struct{ page *template.Template }

type behaviorPageState struct {
	Challenge      captcha.BehaviorChallenge `json:"challenge"`
	ChallengeTitle string                    `json:"challengeTitle"`
	ReturnURL      string                    `json:"returnURL"`
	Locale         string                    `json:"locale"`
	Idempotent     bool                      `json:"idempotent"`
	Text           behaviorPageText          `json:"text"`
}

type behaviorPageText struct {
	Title         string `json:"Title"`
	Checking      string `json:"Checking"`
	Verify        string `json:"Verify"`
	Success       string `json:"Success"`
	RetryOriginal string `json:"retryOriginal"`
	Failed        string `json:"Failed"`
	Expired       string `json:"Expired"`
	Working       string `json:"Working"`
	Hint          string `json:"Hint"`
	Unavailable   string `json:"Unavailable"`
	RetryAfter    string `json:"RetryAfter"`
	Retry         string `json:"Retry"`
	Busy          string `json:"Busy"`
	Continue      string `json:"Continue"`
	Restart       string `json:"Restart"`
	Refresh       string `json:"Refresh"`
	Gesture       string `json:"Gesture"`
	Undo          string `json:"Undo"`
	Keys          string `json:"Keys"`
	Progress      string `json:"Progress"`
	Incomplete    string `json:"Incomplete"`
}

type behaviorPageView struct {
	Lang, Nonce string
	State       template.JS
	Image       template.URL
	Piece       template.URL
}

func NewBehaviorPageRenderer() *BehaviorPageRenderer {
	return &BehaviorPageRenderer{page: template.Must(template.New("behavior").Parse(behaviorPageHTML))}
}

func (r *BehaviorPageRenderer) RenderHTML(in BehaviorPageInput) (string, error) {
	locale := behaviorLocale(in.Locale, in.AcceptLanguage)
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	challenge, title := localizeBehaviorChallenge(locale, in.Challenge)
	state := behaviorPageState{Challenge: challenge, ChallengeTitle: title, ReturnURL: in.ReturnURL, Locale: locale, Idempotent: method == "" || method == "GET" || method == "HEAD", Text: behaviorText(locale)}
	data, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	err = r.page.Execute(&out, behaviorPageView{Lang: locale, Nonce: in.Nonce, State: template.JS(data), Image: safeBehaviorImage(in.Challenge.Presentation.Image), Piece: safeBehaviorImage(in.Challenge.Presentation.Piece)})
	return out.String(), err
}

func localizeBehaviorChallenge(locale string, challenge captcha.BehaviorChallenge) (captcha.BehaviorChallenge, string) {
	kind := challenge.Type
	if kind == captcha.BehaviorRandom && challenge.Presentation.Kind != "" {
		kind = captcha.BehaviorType(challenge.Presentation.Kind)
	}
	if kind == captcha.BehaviorTextClick && challenge.Presentation.ClickCount > 1 {
		switch locale {
		case "zh-CN":
			challenge.Presentation.Prompt = "请按顺序点击字母"
		case "ja-JP":
			challenge.Presentation.Prompt = "左から順に文字を選択"
		default:
			challenge.Presentation.Prompt = "Select the letters in order"
		}
	} else {
		challenge.Presentation.Prompt = behaviorPrompt(locale, kind, challenge.Presentation.Prompt)
	}
	return challenge, behaviorTypeTitle(locale, kind)
}

func safeBehaviorImage(value string) template.URL {
	comma := strings.IndexByte(value, ',')
	if comma <= 0 {
		return ""
	}
	mediaType := strings.ToLower(value[:comma])
	switch mediaType {
	case "data:image/png;base64", "data:image/jpeg;base64", "data:image/jpg;base64", "data:image/gif;base64", "data:image/webp;base64", "data:image/avif;base64":
	default:
		return ""
	}
	encoded := value[comma+1:]
	if encoded == "" {
		return ""
	}
	if _, err := base64.StdEncoding.DecodeString(encoded); err != nil {
		return ""
	}
	return template.URL(value)
}

func behaviorLocale(explicit, accept string) string {
	s := strings.ToLower(strings.TrimSpace(explicit))
	if s == "" {
		s = strings.ToLower(strings.TrimSpace(strings.Split(accept, ",")[0]))
	}
	switch {
	case strings.HasPrefix(s, "zh"):
		return "zh-CN"
	case strings.HasPrefix(s, "ja"):
		return "ja-JP"
	default:
		return "en-US"
	}
}

func behaviorText(locale string) behaviorPageText {
	switch locale {
	case "zh-CN":
		return behaviorPageText{
			Title: "验证您是真人", Checking: "正在检查您的浏览器", Verify: "验证", Success: "验证完成",
			RetryOriginal: "验证已通过，请重新提交原请求", Failed: "验证失败，请重试",
			Expired: "本次验证已失效，请重新获取验证题。", Working: "正在验证…", Hint: "请完成下方操作",
			Unavailable: "此验证题暂时无法显示，请刷新页面。", RetryAfter: "请等待 {seconds} 秒后重试。", Retry: "重试验证", Busy: "验证暂不可用，请稍后重试。",
			Continue: "请再完成一种验证", Restart: "请返回原页面，重新发起验证。", Refresh: "重新获取验证题",
			Gesture:    "操作未完成，请慢一点再试。",
			Incomplete: "请先按提示完成操作。",
			Undo:       "撤销", Keys: "方向键移动，按回车选中，退格键撤销。", Progress: "已选 {done} 个，共 {total} 个",
		}
	case "ja-JP":
		return behaviorPageText{
			Title: "人間であることを確認", Checking: "ブラウザーを確認しています", Verify: "確認", Success: "確認が完了しました",
			RetryOriginal: "確認に成功しました。元の操作をもう一度実行してください", Failed: "確認に失敗しました。もう一度お試しください",
			Expired: "確認の有効期限が切れました。新しい問題を取得してください。", Working: "確認しています…", Hint: "下の操作を完了してください",
			Unavailable: "問題を表示できません。ページを更新してください。", RetryAfter: "{seconds} 秒後にもう一度お試しください。", Retry: "確認を再試行", Busy: "現在確認できません。しばらくしてからもう一度お試しください。",
			Continue: "別の方法でもう一度確認してください", Restart: "元のページに戻り、確認をやり直してください。", Refresh: "新しい問題を取得",
			Gesture:    "もう少しゆっくり操作してください。",
			Incomplete: "先に上の操作を完了してください。",
			Undo:       "戻す", Keys: "矢印キーで移動、Enter で選択、Backspace で取り消します。", Progress: "{total} 個中 {done} 個を選択",
		}
	default:
		return behaviorPageText{
			Title: "Verify you are human", Checking: "Checking your browser", Verify: "Verify", Success: "Verification complete",
			RetryOriginal: "Verification passed. Please retry the original request.", Failed: "Verification failed. Try again.",
			Expired: "This challenge has expired. Please request a new one.", Working: "Verifying…", Hint: "Complete the action below",
			Unavailable: "Unable to display this challenge. Refresh the page.", RetryAfter: "Please wait {seconds} seconds before trying again.", Retry: "Retry verification", Busy: "Verification unavailable. Please try again later.",
			Continue: "Please complete one more check", Restart: "Return to the original page and start verification again.", Refresh: "Get a new challenge",
			Gesture:    "Try again with a slower movement.",
			Incomplete: "Complete the action above before verifying.",
			Undo:       "Undo", Keys: "Use arrows to move, Enter to select and Backspace to undo.", Progress: "{done} of {total} selected",
		}
	}
}

func behaviorTypeTitle(locale string, kind captcha.BehaviorType) string {
	titles := map[captcha.BehaviorType][3]string{
		captcha.BehaviorPOW:           {"工作量证明", "Proof of work", "プルーフ・オブ・ワーク"},
		captcha.BehaviorRotate:        {"旋转校正", "Rotation", "回転調整"},
		captcha.BehaviorAngle:         {"旋转图片", "Image rotation", "画像の回転"},
		captcha.BehaviorTextClick:     {"文字选择", "Character selection", "文字選択"},
		captcha.BehaviorIconClick:     {"图标选择", "Icon selection", "アイコン選択"},
		captcha.BehaviorCurveDraw:     {"曲线描摹", "Curve tracing", "曲線トレース"},
		captcha.BehaviorCurveSlider:   {"曲线滑块", "Curve slider", "曲線スライダー"},
		captcha.BehaviorShapeSlider:   {"拼图滑块", "Puzzle slider", "パズルスライダー"},
		captcha.BehaviorRestoreSlider: {"图像复原", "Image restoration", "画像復元"},
		captcha.BehaviorScratch:       {"刮除验证", "Scratch verification", "スクラッチ認証"},
	}
	values, ok := titles[kind]
	if !ok {
		values = [3]string{"行为验证", "Behavior challenge", "操作認証"}
	}
	switch locale {
	case "zh-CN":
		return values[0]
	case "ja-JP":
		return values[2]
	default:
		return values[1]
	}
}

func behaviorPrompt(locale string, kind captcha.BehaviorType, prompt string) string {
	// Local generators also serve the lab, which uses Chinese prompts.
	if kind == captcha.BehaviorTextClick && strings.HasPrefix(prompt, "请点击字符 ") {
		prompt = "Click character " + strings.TrimPrefix(prompt, "请点击字符 ")
	}
	if kind == captcha.BehaviorIconClick && strings.HasPrefix(prompt, "请点击") && locale != "zh-CN" {
		return localizedIconPrompt(locale, prompt)
	}
	if locale == "en-US" || strings.TrimSpace(prompt) == "" {
		return prompt
	}
	static := map[captcha.BehaviorType][2]string{
		captcha.BehaviorPOW:           {"正在检查浏览器，请稍候", "プルーフ・オブ・ワーク条件を満たす nonce を計算してください"},
		captcha.BehaviorRotate:        {"旋转中间的圆形拼图，让边缘与周围的图案对齐", "中央の円を回して周囲の絵柄と合わせてください"},
		captcha.BehaviorAngle:         {"旋转图片，让画面正立", "画像を回して正しい向きにしてください"},
		captcha.BehaviorCurveDraw:     {"从圆点开始，沿可见曲线描摹到箭头处", "点から矢印まで、表示された曲線をなぞってください"},
		captcha.BehaviorCurveSlider:   {"拖动实线曲线，使其与虚线引导完全重合", "実線の曲線をドラッグして破線ガイドに重ねてください"},
		captcha.BehaviorShapeSlider:   {"拖动滑块，把拼图移到形状相同的缺口", "パズルピースを一致する切り抜き部分へドラッグしてください"},
		captcha.BehaviorRestoreSlider: {"拖动滑块，让图片的上下两部分对齐", "スライダーを動かして画像の上下を揃えてください"},
	}
	index := 0
	if locale == "ja-JP" {
		index = 1
	}
	if values, ok := static[kind]; ok {
		return values[index]
	}
	switch kind {
	case captcha.BehaviorTextClick:
		if value := strings.TrimPrefix(prompt, "Click character "); value != prompt && value != "" {
			if locale == "zh-CN" {
				return "请点击字符 " + value
			}
			return "文字 " + value + " をクリックしてください"
		}
	case captcha.BehaviorIconClick:
		if value, ok := between(prompt, "Click the ", " icon"); ok {
			value = behaviorIconName(locale, value)
			if locale == "zh-CN" {
				return "请点击" + value + "图标"
			}
			return value + "のアイコンをクリックしてください"
		}
	}
	return prompt
}

func localizedIconPrompt(locale, prompt string) string {
	s := strings.TrimPrefix(prompt, "请点击")
	terms := []struct{ original, en, ja string }{
		{"最大的", "largest ", "一番大きい"}, {"最小的", "smallest ", "一番小さい"},
		{"蓝色", "blue ", "青い"}, {"红色", "red ", "赤い"}, {"绿色", "green ", "緑の"}, {"紫色", "purple ", "紫の"}, {"黄色", "yellow ", "黄色い"},
		{"圆形", "circle", "円"}, {"正方形", "square", "正方形"}, {"三角形", "triangle", "三角形"}, {"菱形", "diamond", "ひし形"},
		{"正方体", "cube", "立方体"}, {"圆锥体", "cone", "円すい"}, {"星形", "star", "星"}, {"爱心", "heart", "ハート"}, {"包裹", "package", "荷物"}, {"笑脸", "smiley", "スマイル"},
	}
	var result strings.Builder
	for _, term := range terms {
		if strings.HasPrefix(s, term.original) {
			s = strings.TrimPrefix(s, term.original)
			if locale == "ja-JP" {
				result.WriteString(term.ja)
			} else {
				result.WriteString(term.en)
			}
		}
	}
	if s != "" || result.Len() == 0 {
		return prompt
	}
	if locale == "ja-JP" {
		return result.String() + "を選択してください"
	}
	return "Select the " + result.String()
}

func between(value, prefix, suffix string) (string, bool) {
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, suffix) {
		return "", false
	}
	middle := strings.TrimSuffix(strings.TrimPrefix(value, prefix), suffix)
	return middle, middle != ""
}

func behaviorIconName(locale, name string) string {
	names := map[string][2]string{
		"star": {"星形", "星"}, "heart": {"心形", "ハート"}, "diamond": {"菱形", "ひし形"},
		"triangle": {"三角形", "三角形"}, "square": {"正方形", "正方形"}, "circle": {"圆形", "円"},
		"flag": {"旗帜", "旗"}, "bolt": {"闪电", "稲妻"},
	}
	values, ok := names[name]
	if !ok {
		return name
	}
	if locale == "ja-JP" {
		return values[1]
	}
	return values[0]
}

const behaviorPageHTML = `<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>CheeseWAF</title>
<style nonce="{{.Nonce}}">
:root{color-scheme:light;--ink:#202124;--muted:#667085;--line:#d9dde5;--accent:#1769e0;--bad:#b42318;--ok:#16803a}
*{box-sizing:border-box}
body{margin:0;min-height:100svh;display:grid;place-items:center;background:#f7f8fa;color:var(--ink);font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
.shell{width:min(92vw,430px);padding:28px 24px;background:#fff;border:1px solid var(--line);border-radius:8px;box-shadow:0 10px 28px #18223012}
header{display:flex;align-items:center;gap:12px;margin-bottom:20px}
.mark{width:36px;height:36px;display:grid;place-items:center;border:2px solid var(--accent);border-radius:50%;color:var(--accent);font-weight:700}
h1{font-size:20px;margin:0;letter-spacing:0}
p{margin:4px 0;color:var(--muted)}
#stage{position:relative;overflow:hidden;margin:auto;width:100%;aspect-ratio:320/180;border:1px solid var(--line);border-radius:6px;background:#f1f3f6;touch-action:none;user-select:none}
.hidden{display:none!important}
.slider{width:100%;margin:18px 0 4px;accent-color:var(--accent)}
#unavailable{position:absolute;inset:0;display:grid;place-items:center;padding:24px;text-align:center;color:var(--bad);background:#fff}
button#verify{min-height:44px;width:100%;margin-top:14px;border:0;border-radius:6px;background:var(--accent);color:#fff;cursor:pointer}
button:disabled{opacity:.58;cursor:wait}
.status{min-height:24px;margin-top:12px;text-align:center}
.status.bad{color:var(--bad)}
.status.ok{color:var(--ok)}
#stage.round{width:min(100%,220px);aspect-ratio:1;border-radius:50%}
#challenge-image,#restore-strip-image{position:absolute;inset:0;width:100%;height:100%;object-fit:fill;display:block;pointer-events:none}
#rotate-object{position:absolute;left:50%;top:50%;aspect-ratio:1;overflow:hidden;border-radius:50%;box-shadow:0 0 0 1px #fff9,0 0 0 2px #1769e080;pointer-events:none}
#rotate-image{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);max-width:none;pointer-events:none}
#challenge-piece{position:absolute;left:0;top:0;z-index:3;filter:drop-shadow(0 2px 2px #0005);pointer-events:none}
#challenge-piece.curve-piece{inset:0;width:100%;height:100%;max-width:none;filter:none}
#interaction-overlay,#scratch-canvas{position:absolute;inset:0;width:100%;height:100%;cursor:crosshair}
#drag-handle{position:absolute;width:26px;height:26px;margin:-13px;border:3px solid #fff;border-radius:50%;background:var(--accent);box-shadow:0 1px 5px #0007;z-index:4;pointer-events:none}
.picked{position:absolute;width:28px;height:28px;margin:-14px;border-radius:50%;background:#1769e033;border:2px solid var(--accent);z-index:5;pointer-events:none}
.sr,#key-help{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
#stage:focus-visible+#key-help:not(:empty){position:static;width:auto;height:auto;clip-path:none;white-space:normal;font-size:12px;margin-top:8px}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
#title:focus{outline:none}
#renew{display:block;text-align:center;color:var(--accent);margin-top:8px}
/* Ordered letters extend the existing prompt, not the button row. */
#instruction{display:contents}
#instruction.ordered{display:flex;align-items:center;gap:6px;margin-bottom:4px}
#instruction.ordered p{margin:0}
#letter-order{position:relative;display:flex;height:30px;flex:none;isolation:isolate}
#letter-order #challenge-piece{width:100%;height:100%;filter:none;z-index:-1}
#letter-order span{width:30px}
#letter-order .current{border-bottom:2px solid var(--accent)}
#letter-order .done{opacity:.65;background:#fff;box-shadow:inset 0 -2px var(--ok)}
#undo{min-width:44px;min-height:30px;padding:0 4px;margin-left:auto;color:var(--accent);background:transparent;border:0;font:inherit;cursor:pointer}
#undo:disabled{visibility:hidden}
@media(forced-colors:active){button#verify{border:1px solid ButtonText}#letter-order .current{outline:2px solid Highlight;outline-offset:-2px}}
@media(max-width:480px){.shell{width:100%;min-height:100svh;border:0;border-radius:0;padding:24px 18px;box-shadow:none}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;animation:none!important;transition:none!important}}
</style>
</head>
<body>
<main class="shell">
  <header>
    <div class="mark" aria-hidden="true">C</div>
    <div><h1 id="title" tabindex="-1"></h1><p id="checking" aria-live="polite"></p></div>
  </header>
  <div id="instruction">
    <p id="prompt"></p>
    <div id="letter-order" class="hidden"></div>
    <button id="undo" type="button" class="hidden" disabled></button>
  </div>
  <div id="stage" role="group" aria-describedby="prompt">
    <img id="challenge-image"{{if .Image}} src="{{.Image}}"{{end}} alt="" draggable="false">
    <div id="rotate-object" class="hidden"><img id="rotate-image" alt="" draggable="false"></div>
    <img id="restore-strip-image" class="hidden" alt="" draggable="false">
    <img id="challenge-piece" class="hidden"{{if .Piece}} src="{{.Piece}}"{{end}} alt="" draggable="false">
    <div id="interaction-overlay" class="hidden"></div>
    <canvas id="scratch-canvas" class="hidden"></canvas>
    <i id="drag-handle" class="hidden"></i>
    <div id="unavailable" class="hidden" role="alert"></div>
  </div>
  <p id="key-help"></p>
  <span class="sr" id="progress" role="status"></span>
  <div id="control"><input id="slider-control" class="slider hidden" type="range" min="0" max="10000" value="0"></div>
  <button id="verify" type="button" disabled></button>
  <div id="status" class="status" role="status" aria-live="polite"></div>
  <a id="renew" class="hidden"></a>
</main>
<script nonce="{{.Nonce}}">const S={{.State}};
(() => {
  "use strict";
  const text = S.text;
  const target = S.returnURL || "/";
  const types = new Set(["curve_draw", "curve_slider", "shape_slider", "restore_slider",
    "rotate", "angle", "text_click", "icon_click", "scratch", "pow"]);
  const imageTypes = new Set(["png","jpeg","jpg","gif","webp","avif"].map(t => "data:image/" + t + ";base64"));
  const clamp = n => Math.max(0, Math.min(10000, Math.round(n)));
  const kindOf = c => c.type === "random" ? c.presentation?.kind : c.type;
  let root = document.querySelector("main");
  const clean = root.cloneNode(true);
  clean.querySelectorAll("img").forEach(img => img.removeAttribute("src"));

  function safeImage(value) {
    if (typeof value !== "string") return false;
    const comma = value.indexOf(",");
    if (comma < 1 || !imageTypes.has(value.slice(0, comma).toLowerCase())) return false;
    const payload = value.slice(comma + 1);
    return payload.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(payload);
  }

  function mount(challenge, title, continued) {
    const P = challenge.presentation || {};
    const type = kindOf(challenge);
    const width = Math.max(1, Number(P.width) || 320);
    const height = Math.max(1, Number(P.height) || 180);
    const $ = id => root.querySelector("#" + id);
    const stage = $("stage"), image = $("challenge-image"), piece = $("challenge-piece");
    const slider = $("slider-control"), verify = $("verify"), status = $("status");
    const overlay = $("interaction-overlay"), handle = $("drag-handle"), canvas = $("scratch-canvas");
    const scope = new AbortController();
    const on = (node, event, action) => node.addEventListener(event, action, {signal:scope.signal});
    let submission = null;

    $("title").textContent = title || text.Title;
    $("checking").textContent = continued ? text.Continue : text.Checking;
    $("prompt").textContent = P.prompt || text.Hint;
    verify.textContent = text.Verify;
    if (continued) $("title").focus();
    if (type !== "angle" && type !== "text_click" && type !== "icon_click") {
      stage.style.aspectRatio = width + "/" + height;
    }

    function show(message, kind = "") {
      status.className = "status " + kind;
      status.textContent = message;
    }
    function freeze() {
      scope.abort();
      verify.disabled = slider.disabled = $("undo").disabled = true;
      stage.style.pointerEvents = "none";
    }
    function unavailable() {
      freeze();
      $("unavailable").classList.remove("hidden");
      $("unavailable").textContent = text.Unavailable;
    }
    function restart(reason) {
      const message = S.idempotent ? (reason || text.Expired) : [reason, text.Restart].filter(Boolean).join(" ");
      show(message, "bad");
      if (!S.idempotent) return;
      const renew = $("renew");
      renew.textContent = text.Refresh;
      renew.href = target;
      renew.classList.remove("hidden");
    }
    function prepare(fields) {
      submission = fields;
      show("");
    }
    function coordinate(event) {
      const rect = event.currentTarget.getBoundingClientRect();
      return {x:clamp((event.clientX - rect.left) * 10000 / rect.width),
              y:clamp((event.clientY - rect.top) * 10000 / rect.height)};
    }

    // Keep real input samples from across the gesture, including its endpoints.
    function gesture() {
      const limit = Math.min(128, Math.max(3, Number(P.track?.max_points) || 128));
      const minPoints = Math.max(2, Number(P.track?.min_points) || 2);
      const minDuration = Math.max(0, Number(P.track?.min_duration_ms) || 0);
      let start, points, previous, moves, stride;
      const elapsed = () => Math.max(0, Math.round(performance.now() - start));
      return {
        begin(point) {
          prepare(null);
          start = performance.now();
          previous = point;
          points = [{...point, t:0, type:"down"}];
          moves = 0;
          stride = 1;
        },
        move(point) {
          if (point.x === previous.x && point.y === previous.y) return;
          previous = point;
          if (++moves % stride !== 0) return;
          if (points.length >= limit - 1) {
            points = points.filter((_, i) => i % 2 === 0);
            stride *= 2;
            if (moves % stride !== 0) return;
          }
          points.push({...point, t:elapsed(), type:"move"});
        },
        finish(point, fields) {
          const duration = elapsed();
          if (!moves || points.length + 1 < minPoints || duration < minDuration) {
            prepare(null);
            show(text.Gesture);
            return;
          }
          prepare({...fields, track:[...points, {...point, t:duration, type:"up"}], duration_ms:duration});
        }
      };
    }

    function bindRange(initial, display, pointFor = x => ({x,y:5000})) {
      slider.classList.remove("hidden");
      slider.setAttribute("aria-label", P.prompt || text.Hint);
      slider.value = String(initial);
      const track = gesture();
      let current = initial, pointer = null, keyboard = false;
      let fields = display(current);
      function update() {
        const next = clamp(Number(slider.value));
        if (next === current) return;
        current = next;
        fields = display(current);
        if (pointer !== null || keyboard) track.move(pointFor(current));
        prepare(null);
      }
      function cancel() {
        pointer = null;
        keyboard = false;
        prepare(null);
      }
      on(slider, "pointerdown", event => {
        if (pointer !== null || event.button !== 0) return;
        pointer = event.pointerId;
        keyboard = false;
        track.begin(pointFor(current));
        slider.setPointerCapture?.(pointer);
      });
      on(slider, "input", update);
      on(slider, "change", update);
      on(slider, "pointerup", event => {
        if (event.pointerId !== pointer) return;
        update();
        pointer = null;
        track.finish(pointFor(current), fields);
      });
      for (const event of ["pointercancel", "lostpointercapture"]) {
        on(slider, event, e => { if (pointer === e.pointerId) cancel(); });
      }
      const keys = new Set(["ArrowLeft","ArrowRight","ArrowUp","ArrowDown","Home","End","PageUp","PageDown"]);
      on(slider, "keydown", e => {
        if (pointer !== null || !keys.has(e.key)) return;
        if (!keyboard) track.begin(pointFor(current));
        keyboard = true;
        prepare(null);
      });
      on(slider, "keyup", e => {
        if (keyboard && keys.has(e.key)) track.finish(pointFor(current), fields);
      });
      on(slider, "blur", () => { keyboard = false; });
    }

    function setupAngle() {
      let rotating = image;
      if (type === "rotate") {
        // The center circle is a crop of the same image, not a scaled thumbnail.
        rotating = $("rotate-object");
        const size = Math.min(width, height, Math.max(1, Number(P.piece_size) || 112));
        rotating.style.width = size * 100 / width + "%";
        const crop = $("rotate-image");
        crop.src = image.src;
        crop.style.width = width * 100 / size + "%";
        crop.style.height = height * 100 / size + "%";
        rotating.classList.remove("hidden");
      } else {
        stage.classList.add("round");
      }
      bindRange(0, value => {
        const angle = ((Number(P.initial_angle || 0) + value * 360 / 10000) % 360 + 360) % 360;
        const center = type === "rotate" ? "translate(-50%,-50%) " : "";
        rotating.style.transform = center + "rotate(" + angle + "deg)";
        return {angle:Math.round(angle) % 360};
      });
    }

    function setupPuzzle() {
      if (!piece.getAttribute("src")) return unavailable();
      piece.classList.remove("hidden");
      if (type === "curve_slider") {
        piece.classList.add("curve-piece");
        bindRange(5000, value => {
          piece.style.transform = "translateX(" + ((value - 5000) / 5000 * 16) + "%)";
          return {point:{x:value, y:5000}};
        });
        return;
      }
      const size = Number(P.piece_size) || 64;
      const top = Number(P.piece_y ?? (height - size) / 2);
      const tilt = Math.tan((Number(P.track_angle) || 0) * Math.PI / 180);
      const distance = x => x * (width - size) / 10000;
      const pointFor = x => ({x, y:clamp((top + distance(x) * tilt + size / 2) * 10000 / height)});
      piece.style.width = size * 100 / width + "%";
      piece.style.height = size * 100 / height + "%";
      bindRange(0, value => {
        piece.style.left = distance(value) * 100 / width + "%";
        piece.style.top = (top + distance(value) * tilt) * 100 / height + "%";
        return {point:pointFor(value)};
      }, pointFor);
    }

    function setupRestore() {
      const strip = $("restore-strip-image");
      const initial = Number(P.initial_offset) || 0, max = Number(P.max_offset) || 0;
      const top = P.moving_part !== "bottom";
      image.style.clipPath = top ? "inset(50% 0 0)" : "inset(0 0 50%)";
      strip.style.clipPath = top ? "inset(0 0 50%)" : "inset(50% 0 0)";
      strip.src = image.src;
      strip.classList.remove("hidden");
      bindRange(5000, value => {
        const offset = Math.round((initial + (value - 5000) / 5000 * max) * 100) / 100;
        strip.style.transform = "translateX(" + offset + "%)";
        return {offset};
      });
    }

    function setupClicks() {
      let pointer = null, point = null;
      const count = P.click_count || 1, ordered = count > 1;
      const picks = [], cells = [], undo = $("undo");
      if (ordered) {
        if (type !== "text_click" || count !== 3 || !P.piece) return unavailable();
        const order = $("letter-order");
        $("instruction").classList.add("ordered");
        order.classList.remove("hidden");
        order.append(piece);
        piece.classList.remove("hidden");
        for (let i = 0; i < count; i++) {
          const cell = document.createElement("span");
          order.append(cell);
          cells.push(cell);
        }
        $("key-help").textContent = text.Keys;
        stage.setAttribute("aria-describedby", "prompt key-help");
        undo.textContent = text.Undo;
        undo.classList.remove("hidden");
        on(undo, "click", () => { picks.pop(); refresh(); });
        refresh();
      }
      overlay.classList.remove("hidden");
      stage.tabIndex = 0;
      function refresh() {
        undo.disabled = picks.length === 0;
        cells.forEach((cell,i) => {
          cell.classList.toggle("done", i < picks.length);
          cell.classList.toggle("current", i === picks.length);
        });
        overlay.replaceChildren();
        for (const pick of picks) {
          const mark = document.createElement("span");
          mark.className = "picked";
          mark.setAttribute("aria-hidden", "true");
          mark.style.left = pick.x / 100 + "%";
          mark.style.top = pick.y / 100 + "%";
          overlay.append(mark);
        }
        prepare(picks.length === count ? {points:picks.slice()} : null);
        $("progress").textContent = text.Progress.replace("{done}",String(picks.length)).replace("{total}",String(count));
      }
      function mark(next) {
        point = next;
        handle.classList.toggle("hidden", !point);
        if (point) {
          handle.style.left = point.x / 100 + "%";
          handle.style.top = point.y / 100 + "%";
        }
        if (!ordered) prepare(point ? {point} : null);
      }
      function pick(q) {
        if (!ordered) return mark(q);
        if (picks.length < count && !picks.some(p => Math.abs(p.x-q.x)<500 && Math.abs(p.y-q.y)<800)) {
          picks.push(q);
        }
        handle.classList.add("hidden");
        refresh();
      }
      on(overlay, "pointerdown", e => {
        if (pointer !== null || e.button !== 0) return;
        pointer = e.pointerId;
        if (!ordered) prepare(null);
      });
      on(overlay, "pointercancel", e => {
        if (pointer !== e.pointerId) return;
        pointer = null;
        mark(null);
      });
      on(overlay, "pointerup", e => {
        if (pointer !== e.pointerId) return;
        pointer = null;
        pick(coordinate(e));
      });
      on(stage, "keydown", e => {
        if (e.key === "Escape") {
          mark(null);
          if (ordered) { picks.length = 0; refresh(); }
          return;
        }
        if (ordered && (e.key === "Backspace" || e.key === "Delete")) {
          e.preventDefault();
          picks.pop();
          refresh();
          return;
        }
        if (ordered && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          if (point && !e.repeat) pick(point);
          return;
        }
        const step = e.shiftKey ? 500 : 100;
        const q = point ? {...point} : {x:5000, y:5000};
        if (e.key === "ArrowLeft") q.x -= step;
        else if (e.key === "ArrowRight") q.x += step;
        else if (e.key === "ArrowUp") q.y -= step;
        else if (e.key === "ArrowDown") q.y += step;
        else return;
        e.preventDefault();
        mark({x:clamp(q.x), y:clamp(q.y)});
      });
    }

    function setupDrawing() {
      const scratch = type === "scratch";
      const ctx = canvas.getContext("2d");
      if (!ctx || (scratch && !piece.getAttribute("src"))) return unavailable();
      canvas.width = width;
      canvas.height = height;
      const track = gesture();
      let pointer = null, previous;
      function reset() {
        ctx.globalCompositeOperation = "source-over";
        ctx.clearRect(0, 0, width, height);
        if (scratch) ctx.drawImage(piece, 0, 0, width, height);
        ctx.globalCompositeOperation = scratch ? "destination-out" : "source-over";
        ctx.lineWidth = scratch ? 36 : 4;
        ctx.lineCap = "round";
        ctx.strokeStyle = "#1769e0";
      }
      function paint(point) {
        ctx.beginPath();
        ctx.moveTo(previous.x * width / 10000, previous.y * height / 10000);
        ctx.lineTo(point.x * width / 10000, point.y * height / 10000);
        ctx.stroke();
        previous = point;
      }
      function ready() {
        reset();
        canvas.classList.remove("hidden");
        image.classList.remove("hidden");
      }
      if (scratch && !piece.naturalWidth) {
        image.classList.add("hidden");
        on(piece, "load", ready);
      } else ready();
      on(canvas, "pointerdown", e => {
        if (pointer !== null || e.button !== 0) return;
        pointer = e.pointerId;
        canvas.setPointerCapture?.(pointer);
        previous = coordinate(e);
        reset();
        track.begin(previous);
      });
      on(canvas, "pointermove", e => {
        if (pointer !== e.pointerId) return;
        const point = coordinate(e);
        paint(point);
        track.move(point);
      });
      on(canvas, "pointerup", e => {
        if (pointer !== e.pointerId) return;
        pointer = null;
        const point = coordinate(e);
        paint(point);
        track.finish(point, {point});
      });
      for (const event of ["pointercancel", "lostpointercapture"]) {
        on(canvas, event, e => {
          if (pointer !== e.pointerId) return;
          pointer = null;
          prepare(null);
          reset();
        });
      }
    }

    async function pow(){const salt=P.pow_salt||"",bits=P.pow_difficulty||0;if(!salt||!bits)return "";for(let n=0;n<2000000;n++){const v=String(n),buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(salt+":"+v)),a=new Uint8Array(buf);let z=0;for(const b of a){if(b===0){z+=8;continue}z+=Math.clz32(b)-24;break}if(z>=bits)return v}return ""}

    function handoff(data) {
      const next = data?.next;
      const c = next?.challenge;
      if (continued || data?.valid !== false || data?.clearance !== false ||
          !c || typeof c.token !== "string" || !c.token.trim() || c.token === challenge.token ||
          !types.has(kindOf(c)) || kindOf(c) === type || !c.presentation) {
        restart();
        return;
      }
      // Copy only challenge content. Navigation and method remain those of the original request.
      const replacement = clean.cloneNode(true);
      root.replaceWith(replacement);
      root = replacement;
      mount(c, typeof next.challengeTitle === "string" ? next.challengeTitle : "", true);
    }

    function waitForRetry(body, seconds) {
      if (!Number.isSafeInteger(seconds) || seconds < 1 || seconds > 86400) return restart(text.Busy);
      show(text.RetryAfter.replace("{seconds}", String(seconds)), "bad");
      // The timer only updates controls. Never replay the original request
      // or submit a verification in the background.
      setTimeout(() => {
        if (!verify.isConnected) return;
        if (!body) return restart();
        show("");
        verify.textContent = text.Retry;
        verify.disabled = false;
        verify.addEventListener("click", () => {
          verify.disabled = true;
          send(body);
        }, {once:true});
      }, seconds * 1000);
    }

    async function submit() {
      if (verify.disabled || scope.signal.aborted) return;
      // The original primary action stays available. An incomplete attempt
      // only displays a local hint; it must never consume a server attempt.
      if (!submission) {
        show(text.Incomplete, "bad");
        return;
      }
      freeze();
      show(text.Working);
      try {
        const response = {token:challenge.token, ...submission};
        if (type === "pow") response.proof = await pow();
        await send(JSON.stringify(response));
      } catch {
        restart(text.Busy);
      }
    }

    async function send(body) {
      show(text.Working);
      try {
        const r = await fetch("` + behaviorVerifyEndpoint + `", {
          method:"POST", headers:{"Content-Type":"application/json","Accept":"application/json"},
          credentials:"same-origin", cache:"no-store", redirect:"error", body
        });
        if (r.status === 429 || r.status === 503) {
          const seconds = Number(r.headers.get("Retry-After"));
          if (r.status === 503) {
            const {data} = await r.json();
            if (data?.retryable !== true || data?.valid !== false || data?.clearance !== false) {
              return restart(text.Busy);
            }
          }
          waitForRetry(r.status === 503 ? body : null, seconds);
          return;
        }
        if (r.status === 409) return restart();
        if (r.status === 401) {
          show(S.idempotent ? text.Failed : text.Restart, "bad");
          if (S.idempotent) setTimeout(() => location.assign(target), 1000);
          return;
        }
        const {data} = await r.json();
        if (r.status === 202) return handoff(data);
        if (r.status !== 200 || data?.valid !== true || data?.clearance !== true) {
          restart();
          return;
        }
        show(S.idempotent ? text.Success : text.retryOriginal, "ok");
        if (S.idempotent) location.replace(target);
      } catch {
        restart(text.Busy);
      }
    }

    on(verify, "click", submit);
    verify.disabled = false;
    if (type === "pow") {
      stage.classList.add("hidden");
      prepare({});
      return;
    }
    if (!types.has(type) || !safeImage(P.image) || (P.piece && !safeImage(P.piece))) return unavailable();
    on(image, "error", unavailable);
    image.src = P.image;
    if (P.piece) {
      on(piece, "error", unavailable);
      piece.src = P.piece;
    }
    switch (type) {
      case "rotate": case "angle": setupAngle(); break;
      case "curve_slider": case "shape_slider": setupPuzzle(); break;
      case "restore_slider": setupRestore(); break;
      case "curve_draw": case "scratch": setupDrawing(); break;
      case "text_click": case "icon_click": setupClicks(); break;
    }
  }

  mount(S.challenge, S.challengeTitle, false);
})();
</script>
</body></html>`
