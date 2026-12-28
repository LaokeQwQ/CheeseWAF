package bot

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha"
	"golang.org/x/net/html"
)

const testPNGData = "data:image/png;base64," + "iVBORw0KGgo="

func TestBehaviorPageRendererSecurityAndContract(t *testing.T) {
	page := renderBehaviorPage(t, BehaviorPageInput{
		Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorCurveSlider, Token: `tok</script><script>alert(1)</script>`, Presentation: captcha.BehaviorPresentation{Kind: "curve_slider", Image: testPNGData, Piece: "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("png"))}},
		Nonce:     "nonce-123", ReturnURL: `/done?x=</script><script>alert(2)</script>`, Method: "GET", Locale: "zh-CN",
	})
	doc := parseBehaviorPage(t, page)
	if got := attrByID(doc, "challenge-image", "src"); got != testPNGData {
		t.Fatalf("challenge image src = %q", got)
	}
	if got := attrByID(doc, "challenge-piece", "src"); !strings.HasPrefix(got, "data:image/png;base64,") {
		t.Fatalf("piece image src = %q", got)
	}
	for _, want := range []string{`nonce="nonce-123"`, `/.well-known/cheesewaf/challenge/v1/verify`, `location.replace`, `method:"POST"`} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{`https://`, `http://`, `answer`, `tok</script>`, `/done?x=</script>`, `innerHTML=P.image`, `innerHTML=P.piece`} {
		if strings.Contains(page, bad) {
			t.Errorf("unsafe output %q", bad)
		}
	}
	if !strings.Contains(page, `\u003c/script\u003e`) {
		t.Fatal("JSON was not safely escaped")
	}
}

func TestBehaviorPageRejectsUnsupportedImageData(t *testing.T) {
	page := renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorShapeSlider, Presentation: captcha.BehaviorPresentation{Image: `data:text/html;base64,PHNjcmlwdD4=`, Piece: `data:image/svg+xml,%3Csvg%3E`}}})
	doc := parseBehaviorPage(t, page)
	if attrByID(doc, "challenge-image", "src") != "" || attrByID(doc, "challenge-piece", "src") != "" {
		t.Fatal("unsupported or non-base64 image data was rendered")
	}
}

func TestBehaviorPageRendererLocaleAndNonIdempotentSemantics(t *testing.T) {
	for _, tc := range []struct {
		locale string
		texts  []string
	}{
		{"zh-CN", []string{"验证您是真人", "正在检查您的浏览器", "验证"}},
		{"ja-JP", []string{"人間であることを確認", "ブラウザーを確認しています", "確認"}},
	} {
		page := renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorRotate, Token: "t", Presentation: captcha.BehaviorPresentation{Image: testPNGData}}, Locale: tc.locale, Method: "POST", ReturnURL: "/checkout"})
		for _, text := range tc.texts {
			if !strings.Contains(page, text) {
				t.Errorf("locale %s missing %q", tc.locale, text)
			}
		}
		if strings.Contains(page, `"Title":"???`) || strings.Contains(page, `"Checking":"???`) {
			t.Errorf("locale %s contains question-mark placeholders", tc.locale)
		}
		if !strings.Contains(page, `retryOriginal`) || !strings.Contains(page, `"idempotent":false`) {
			t.Fatal("non-idempotent state missing")
		}
	}
}

func TestBehaviorPageLocalizesTypeTitleAndDynamicPrompt(t *testing.T) {
	tests := []struct {
		name       string
		locale     string
		kind       captcha.BehaviorType
		prompt     string
		wantLocale string
		wantTitle  string
		wantPrompt string
	}{
		{"Chinese angle", "zh-CN", captcha.BehaviorAngle, "Rotate the image to its upright position", "zh-CN", "旋转图片", "旋转图片，让画面正立"},
		{"Chinese rotate", "zh-CN", captcha.BehaviorRotate, "Rotate the center image until its edges align", "zh-CN", "旋转校正", "旋转中间的圆形拼图，让边缘与周围的图案对齐"},
		{"Local English letter", "en-US", captcha.BehaviorTextClick, "请点击字符 A", "en-US", "Character selection", "Click character A"},
		{"Local English icon", "en-US", captcha.BehaviorIconClick, "请点击最大的蓝色三角形", "en-US", "Icon selection", "Select the largest blue triangle"},
		{"Local Japanese icon", "ja-JP", captcha.BehaviorIconClick, "请点击最小的红色圆形", "ja-JP", "アイコン選択", "一番小さい赤い円を選択してください"},
		{"English text", "en-US", captcha.BehaviorTextClick, "Click character \u4e2d", "en-US", "Character selection", "Click character \u4e2d"},
		{"Japanese icon", "ja-JP", captcha.BehaviorIconClick, "Click the star icon", "ja-JP", "\u30a2\u30a4\u30b3\u30f3\u9078\u629e", "\u661f\u306e\u30a2\u30a4\u30b3\u30f3\u3092\u30af\u30ea\u30c3\u30af\u3057\u3066\u304f\u3060\u3055\u3044"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			page := renderBehaviorPage(t, BehaviorPageInput{
				Challenge: captcha.BehaviorChallenge{Type: tc.kind, Token: "opaque-token", Presentation: captcha.BehaviorPresentation{Kind: string(tc.kind), Prompt: tc.prompt, Image: testPNGData}},
				Locale:    tc.locale,
			})
			for _, want := range []string{`lang="` + tc.wantLocale + `"`, `"challengeTitle":"` + tc.wantTitle + `"`, `"prompt":"` + tc.wantPrompt + `"`, `"token":"opaque-token"`} {
				if !strings.Contains(page, want) {
					t.Errorf("page missing %q", want)
				}
			}
			if tc.locale != "en-US" && strings.Contains(page, `"prompt":"`+tc.prompt+`"`) {
				t.Errorf("prompt remained untranslated: %q", tc.prompt)
			}
		})
	}
}

func TestBehaviorPageKeepsOriginalShell(t *testing.T) {
	page := renderBehaviorPage(t, BehaviorPageInput{
		Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorTextClick, Presentation: captcha.BehaviorPresentation{
			Image: testPNGData, Piece: testPNGData, ClickCount: 3,
		}},
		Locale: "zh-CN",
	})
	doc := parseBehaviorPage(t, page)
	verify, undo := findByID(doc, "verify"), findByID(doc, "undo")
	if verify == nil || verify.Parent.Data != "main" || undo == nil || undo.Parent != findByID(doc, "instruction") {
		t.Fatal("the full-width verify action and the inline undo must not share a button row")
	}
	for _, want := range []string{
		`<div class="mark" aria-hidden="true">C</div>`,
		`--accent:#1769e0`, `width:min(92vw,430px)`,
		`@media(max-width:480px){.shell{width:100%;min-height:100svh`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing original verification style: %s", want)
		}
	}
}

func TestBehaviorPageHasTypeSpecificControls(t *testing.T) {
	page := renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorRandom, Token: "t"}})
	doc := parseBehaviorPage(t, page)
	for _, id := range []string{"challenge-image", "challenge-piece", "interaction-overlay", "scratch-canvas", "rotate-object", "rotate-image", "drag-handle", "slider-control", "unavailable", "renew"} {
		if findByID(doc, id) == nil {
			t.Errorf("missing control %q", id)
		}
	}
	if findByID(doc, "angle-pointer") != nil {
		t.Fatal("obsolete dial pointer still present")
	}
	script := scriptText(doc)
	for _, kind := range []captcha.BehaviorType{captcha.BehaviorCurveDraw, captcha.BehaviorCurveSlider, captcha.BehaviorShapeSlider, captcha.BehaviorRestoreSlider, captcha.BehaviorRotate, captcha.BehaviorAngle, captcha.BehaviorScratch, captcha.BehaviorTextClick, captcha.BehaviorIconClick} {
		if !strings.Contains(script, `"`+string(kind)+`"`) {
			t.Errorf("missing controller: %s", kind)
		}
	}
	for _, term := range []string{"innerHTML", "eval(", "new Function(", "anglePointer", "next.returnURL", "next.idempotent", "next.text"} {
		if strings.Contains(script, term) {
			t.Errorf("unexpected script feature %s", term)
		}
	}
}

func TestBehaviorPageSuccessRequiresServerValidAndClearance(t *testing.T) {
	script := behaviorPageScript(t, captcha.BehaviorRotate, captcha.BehaviorPresentation{Image: testPNGData})
	for _, want := range []string{
		`if (r.status === 202) return handoff(data)`,
		`r.status !== 200 || data?.valid !== true || data?.clearance !== true`,
		`if (S.idempotent) location.replace(target)`,
		`const target = S.returnURL || "/"`,
		`if (S.idempotent) setTimeout(() => location.assign(target), 1000)`,
		`if (r.status === 409) return restart()`,
		`if (!S.idempotent) return`,
		`scope.abort()`,
		`if (continued ||`,
		`kindOf(c) === type`,
		`c.token === challenge.token`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing transition guard: %s", want)
		}
	}
	if strings.Count(script, "fetch(") != 1 || strings.Count(script, "location.replace(") != 1 {
		t.Fatal("expected one verification path and one success navigation")
	}
}

func TestBehaviorPageRotateAndAngleUsePresentationContract(t *testing.T) {
	page := renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorRotate, Presentation: captcha.BehaviorPresentation{Image: testPNGData}}})
	for _, want := range []string{
		`#stage.round{width:min(100%,220px);aspect-ratio:1;border-radius:50%}`,
		`crop.src = image.src`, `Number(P.piece_size) || 112`,
		`rotating = $("rotate-object")`, `let rotating = image`, `stage.classList.add("round")`,
		`return {angle:Math.round(angle) % 360}`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("rotation contract missing %s", want)
		}
	}
}

func TestBehaviorPageContinuousGesturesUseRealSamples(t *testing.T) {
	script := behaviorPageScript(t, captcha.BehaviorCurveSlider, captcha.BehaviorPresentation{Image: testPNGData, Piece: testPNGData})
	for _, want := range []string{
		`track.begin(pointFor(current))`, `track.move(pointFor(current))`, `track.finish(pointFor(current), fields)`,
		`points.push({...point, t:elapsed(), type:"move"})`, `duration < minDuration`,
		`"pointercancel", "lostpointercapture"`, `ctx.drawImage(piece, 0, 0, width, height)`,
		`piece.classList.add("curve-piece")`, `return {point:{x:value, y:5000}}`,
		`P.moving_part !== "bottom"`, `initial + (value - 5000) / 5000 * max`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("gesture contract missing %s", want)
		}
	}
	for _, term := range []string{"Math.max(minDuration", "Math.round(duration/2)", "response.track=["} {
		if strings.Contains(script, term) {
			t.Errorf("gesture must use actual samples, found %q", term)
		}
	}
}

func TestBehaviorPageWaitsForManualRetryDuringCooldown(t *testing.T) {
	script := behaviorPageScript(t, captcha.BehaviorRotate, captcha.BehaviorPresentation{Image: testPNGData})
	_, rest, found := strings.Cut(script, `if (r.status === 429 || r.status === 503)`)
	wait, _, hasConflict := strings.Cut(rest, `if (r.status === 409)`)
	if !found || !hasConflict || !strings.Contains(wait, `r.headers.get("Retry-After")`) || !strings.Contains(wait, "return;") {
		t.Fatal("missing cooldown before the normal verification result")
	}
	for _, trigger := range []string{"setTimeout(", "location.", "fetch(", "verify.click("} {
		if strings.Contains(wait, trigger) {
			t.Errorf("cooldown must not automatically retry: %q", trigger)
		}
	}
	for _, locale := range []string{"zh-CN", "ja-JP", "en-US"} {
		txt := behaviorText(locale)
		if !strings.Contains(txt.RetryAfter, "{seconds}") || txt.Retry == "" || txt.Busy == "" || txt.Continue == "" || txt.Refresh == "" || txt.Restart == "" {
			t.Errorf("missing continuation or cooldown translation for %s", locale)
		}
	}
}

// Exercise only presentation state. The server is a local stub: it never
// verifies a response, grants clearance, or requests an external resource.
func TestBehaviorPageHandoffDOM(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js not available")
	}
	const jsdom = "../../../web/node_modules/jsdom"
	if _, err := os.Stat(jsdom + "/package.json"); os.IsNotExist(err) {
		t.Skip("install web dev dependencies for the optional DOM test")
	}
	pages := make(map[string]string)
	for _, method := range []string{"GET", "POST"} {
		pages[method] = renderBehaviorPage(t, BehaviorPageInput{
			Challenge: captcha.BehaviorChallenge{
				Type: captcha.BehaviorIconClick, Token: "ui-only",
				Presentation: captcha.BehaviorPresentation{Image: testPNGData},
			}, Locale: "zh-CN", Method: method, ReturnURL: "/protected",
		})
	}
	pages["ORDER"] = renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{
		Type: captcha.BehaviorTextClick, Token: "ui-only", Presentation: captcha.BehaviorPresentation{Image: testPNGData, Piece: testPNGData, ClickCount: 3},
	}, Locale: "zh-CN", Method: "GET", ReturnURL: "/protected"})
	data, err := json.Marshal(pages)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const script = `
const assert=require("node:assert/strict");
const {JSDOM}=require("../../../web/node_modules/jsdom");
const pages=JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const tick=()=>new Promise(resolve=>setImmediate(resolve));

async function check(method, kind, statusCode) {
  const errors=[], requests=[];
  const dom=new JSDOM(pages[method],{
    url:"https://ui.example/protected",
    runScripts:"dangerously",
    beforeParse(w) {
      w.addEventListener("error", e=>errors.push(e.message));
      w.fetch=async (url,init)=>{
        requests.push(url);
        const first=requests.length===1;
        const status=first?202:statusCode;
        const image=kind==="unavailable"?"data:text/plain;base64,YQ==":"data:image/png;base64,iVBORw0KGgo=";
        const type=first?(kind==="unavailable"?"rotate":kind):"shape_slider";
        const next={
          challenge:{type, token:first?"next-ui":"third-ui", presentation:{image, piece_size:112, width:320,height:180}},
          challengeTitle:"本地演示",returnURL:"/ignored",idempotent:method!=="GET"
        };
        return {status,headers:{get:()=>"5"},json:async()=>({data:{valid:false,clearance:false,next}})};
      };
    }
  });
  try {
    const w=dom.window, el=id=>w.document.getElementById(id);
    const initial=el("verify"), oldStage=el("stage");
    const key=(node,event)=>node.dispatchEvent(new w.KeyboardEvent(event,{key:"ArrowRight"}));
    key(oldStage,"keydown");
    initial.click();
    initial.click();
    await tick();
    assert.deepEqual(errors,[]);
    assert.equal(requests.length,1);
    assert.notEqual(initial,el("verify"));
    assert.equal(el("title").textContent,"本地演示");
    assert.equal(el("checking").textContent,"请再完成一种验证");
    assert.equal(el("verify").disabled,kind==="unavailable");
    assert.ok(el("drag-handle").classList.contains("hidden"));
    key(oldStage,"keydown");
    initial.click();
    await tick();
    assert.equal(requests.length,1);
    if (kind==="unavailable") {
      assert.ok(!el("unavailable").classList.contains("hidden"));
      assert.ok(!el("challenge-image").hasAttribute("src"));
      return;
    }
    const range=el("slider-control"),base=el("challenge-image"),disc=el("rotate-object");
    // jsdom has no native active pointer to capture; dispatch to the range directly.
    range.setPointerCapture=()=>{};
    const pointer=type=>range.dispatchEvent(new w.PointerEvent(type,{pointerId:3,button:0}));
    const adjust=position=>{
      range.value=position;
      range.dispatchEvent(new w.Event("input"));
    };
    const moving=kind==="rotate"?disc:base, before=moving.style.transform;
    pointer("pointerdown");
    adjust("300");
    assert.notEqual(moving.style.transform,before);
    if (kind==="rotate") {
      assert.equal(base.style.transform,"");
      assert.equal(el("rotate-image").src,base.src);
      assert.equal(disc.style.width,"35%");
    } else {
      assert.ok(el("stage").classList.contains("round"));
      assert.ok(disc.classList.contains("hidden"));
    }
    pointer("pointercancel");
    pointer("pointerup");
    el("verify").click();
    assert.equal(requests.length,1);
    key(range,"keydown");
    adjust("420");
    key(range,"keyup");
    el("verify").click();
    await tick();
    assert.deepEqual(errors,[]);
    assert.equal(requests.length,2);
    assert.equal(requests[0],requests[1]);
    assert.equal(range,el("slider-control"));
    assert.equal(range.disabled,true);
    assert.equal(el("verify").disabled,true);
    const manual=method==="GET"&&(statusCode===202||statusCode===409);
    assert.equal(el("renew").getAttribute("href"),manual?"/protected":null);
    assert.equal(w.location.pathname,"/protected");
  } finally { dom.window.close(); }
}
// Only an explicit retryable response may resubmit the identical verification
// body, and only after a second click. Never repeat the original POST.
async function checkRetry(method, retryable) {
  const requests=[], timers=[];
  const dom=new JSDOM(pages[method],{
    url:"https://ui.example/protected",runScripts:"dangerously",
    beforeParse(w) {
      w.setTimeout=(callback,delay)=>{timers.push({callback,delay});};
      w.fetch=async (url,init)=>{
        requests.push({url,body:init.body,method:init.method});
        if(requests.length===1) return {
          status:503,headers:{get:()=>"2"},
          json:async()=>({data:{valid:false,clearance:false,retryable}})
        };
        return {status:409};
      };
    }
  });
  try {
    const w=dom.window, el=id=>w.document.getElementById(id);
    const verify=el("verify");
    el("stage").dispatchEvent(new w.KeyboardEvent("keydown",{key:"ArrowRight"}));
    verify.click();
    await tick();
    assert.equal(verify.disabled,true);
    assert.equal(requests.length,1);
    assert.equal(requests[0].method,"POST");
    assert.notEqual(requests[0].url,"/protected");
    if (retryable) {
      assert.equal(timers.length,1);
      assert.equal(timers[0].delay,2000);
      verify.click();
      timers[0].callback();
      await tick();
      assert.equal(requests.length,1);
      assert.equal(verify.disabled,false);
      assert.equal(verify.textContent,"重试验证");
      verify.click();verify.click();
      await tick();
      assert.equal(requests.length,2);
      assert.deepEqual(requests[1],requests[0]);
      assert.equal(verify.disabled,true);
    }
    assert.equal(w.location.pathname,"/protected");
    assert.equal(el("renew").getAttribute("href"),method==="GET"?"/protected":null);
    if (method==="POST") assert.match(el("status").textContent,/返回原页面/);
  } finally { dom.window.close(); }
}
// Local DOM only. Check undo, no duplicate picks, and deliberate confirmation.
function checkOrder() {
  const dom=new JSDOM(pages.ORDER,{runScripts:"dangerously",url:"https://ui.example/protected"});
  try {
    const w=dom.window, el=id=>w.document.getElementById(id), stage=el("stage");
    const key=k=>stage.dispatchEvent(new w.KeyboardEvent("keydown",{key:k,shiftKey:true}));
    const advance=()=>{ key("ArrowRight");key("ArrowRight");key("Enter"); };
    const count=()=>w.document.querySelectorAll(".picked").length;
    let attempts=0;
    w.fetch=async()=>{ attempts++; throw Error("unexpected submission"); };
    const incomplete=()=>{
      el("verify").click();
      assert.equal(attempts,0);
      assert.equal(el("status").textContent,"请先按提示完成操作。");
      assert.equal(el("verify").disabled,false);
    };
    assert.equal(w.document.querySelector("header .mark").textContent,"C");
    assert.equal(el("checking").textContent,"正在检查您的浏览器");
    assert.equal(el("verify").parentElement.tagName,"MAIN");
    assert.equal(el("undo").parentElement,el("instruction"));
    assert.equal(w.getComputedStyle(el("undo")).visibility,"hidden");
    assert.equal(el("prompt").textContent,"请按顺序点击字母");
    assert.equal(el("letter-order").querySelectorAll("span").length,3);
    assert.equal(el("undo").disabled,true);
    incomplete();
    advance();key("Enter");
    assert.equal(el("status").textContent,"");
    assert.equal(w.getComputedStyle(el("undo")).visibility,"visible");
    assert.equal(count(),1);
    advance();el("undo").click();
    assert.equal(count(),1);
    key("Backspace");
    assert.equal(count(),0);
    advance();advance();
    incomplete();
    advance();
    assert.equal(count(),3);
    assert.equal(el("verify").disabled,false);
    key("Escape");
    incomplete();
    assert.equal(count(),0);
  } finally { dom.window.close(); }
}
(async()=>{
  checkOrder();
  for (const method of ["GET","POST"]) {
    await checkRetry(method,true);
    await checkRetry(method,false);
  }
  await check("GET","rotate",202);
  await check("GET","angle",409);
  await check("POST","rotate",409);
  await check("GET","angle",429);
  await check("GET","unavailable",409);
})().catch(err=>{console.error(err);process.exitCode=1});
`
	cmd := exec.CommandContext(ctx, node, "-e", script)
	cmd.Stdin = bytes.NewReader(data)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("DOM handoff: %v\n%s", err, out)
	}
}

func TestBehaviorPageRendererAcceptLanguageFallback(t *testing.T) {
	page := renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{Type: captcha.BehaviorPOW, Token: "t"}, AcceptLanguage: "ja,en;q=0.8"})
	if !strings.Contains(page, `lang="ja-JP"`) {
		t.Fatal("Accept-Language was not applied")
	}
}

func renderBehaviorPage(t *testing.T, input BehaviorPageInput) string {
	t.Helper()
	page, err := NewBehaviorPageRenderer().RenderHTML(input)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func behaviorPageScript(t *testing.T, kind captcha.BehaviorType, presentation captcha.BehaviorPresentation) string {
	t.Helper()
	presentation.Kind = string(kind)
	return scriptText(parseBehaviorPage(t, renderBehaviorPage(t, BehaviorPageInput{Challenge: captcha.BehaviorChallenge{Type: kind, Token: "opaque-token", Presentation: presentation}, ReturnURL: "/protected/resource", Method: "GET"})))
}

func parseBehaviorPage(t *testing.T, page string) *html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func findByID(node *html.Node, id string) *html.Node {
	if node.Type == html.ElementNode {
		for _, attr := range node.Attr {
			if attr.Key == "id" && attr.Val == id {
				return node
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findByID(child, id); found != nil {
			return found
		}
	}
	return nil
}

func attrByID(doc *html.Node, id, name string) string {
	node := findByID(doc, id)
	if node == nil {
		return ""
	}
	for _, attr := range node.Attr {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

func scriptText(node *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && current.Data == "script" && current.FirstChild != nil {
			b.WriteString(current.FirstChild.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return b.String()
}
