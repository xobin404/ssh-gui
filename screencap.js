'use strict';
/**
 * 远端截屏：命令构造 + 探测结果解析
 *
 * 独立成模块，便于对「不在目标设备留下截屏图片」这一要求做单元测试。
 *
 * 不残留的三道保险：
 *   1) 优先用「直接输出到 stdout」的方式（ffmpeg / import / grim）——完全不落盘；
 *   2) 必须落盘的方式（scrot / gnome-screenshot / macOS screencapture）写入
 *      mktemp -d 生成的 0700 私有临时目录，并用 trap 挂 EXIT/INT/TERM/HUP，
 *      正常结束、报错、被中断、SSH 断开都会 rm -rf 掉整个目录；
 *   3) 客户端停止监控 / 会话断开时，再用 sweep 命令兜底清理命名空间内的残留。
 *
 * 使用私有临时目录（而不是固定文件名）同时避免了两路抓帧互相覆盖的竞争。
 */

/** 所有临时文件都放在这个命名空间下，便于精确清理、不误伤用户文件 */
const SCREEN_TMP_NAMESPACE = '.sshgui';

/** 探测远端截屏能力；输出用 key=value 便于解析 */
const SCREEN_PROBE_CMD = [
  'echo "OS=$(uname -s 2>/dev/null)"',
  'echo "DISPLAY=${DISPLAY:-}"',
  'echo "WAYLAND=${WAYLAND_DISPLAY:-}"',
  'for c in ffmpeg import scrot grim screencapture gnome-screenshot; do',
  '  printf "%s=%s\\n" "$c" "$(command -v $c 2>/dev/null || true)"',
  'done',
].join('\n');

/** 兜底清理：只删我们自己命名空间内的条目 */
const SCREEN_SWEEP_CMD =
  'rm -rf "${TMPDIR:-/tmp}"/' + SCREEN_TMP_NAMESPACE + '.* 2>/dev/null; '
  + 'rm -rf /tmp/' + SCREEN_TMP_NAMESPACE + '.* 2>/dev/null; echo swept';

/** 需要落盘的方式 */
const TEMP_FILE_METHODS = ['scrot', 'gnome', 'macos'];

/** 纯 stdout 输出、远端不落盘的方式 */
const STDOUT_METHODS = ['ffmpeg', 'import', 'grim'];

function screenMethodWritesTemp(methodId) {
  return TEMP_FILE_METHODS.indexOf(methodId) !== -1;
}

/**
 * 把「必须落盘」的命令包进私有临时目录 + trap 兜底清理。
 * 以 `;` 串联，最后一段是真正的抓屏并 cat 出来。
 */
function wrapWithTempCleanup(inner) {
  return [
    // mktemp -d 建 0700 目录；个别精简系统没有 mktemp 时退化为手工建目录
    'd=$(mktemp -d "${TMPDIR:-/tmp}/' + SCREEN_TMP_NAMESPACE + '.XXXXXX" 2>/dev/null)',
    '[ -n "$d" ] || { d="${TMPDIR:-/tmp}/' + SCREEN_TMP_NAMESPACE + '.$$"; mkdir -p "$d" && chmod 700 "$d"; }',
    // 无论正常结束还是被中断，都清掉整个临时目录
    "trap 'rm -rf \"$d\"' EXIT INT TERM HUP",
    inner,
  ].join('; ');
}

/**
 * 生成截屏命令
 * @param {string} method  ffmpeg|import|grim|scrot|gnome|macos
 * @param {{display:string,scale:number,quality:number}} o
 */
function screenCommand(method, o) {
  switch (method) {
    /* ---- 直接输出到 stdout，远端完全不落盘 ---- */
    case 'ffmpeg':
      return `ffmpeg -hide_banner -loglevel error -f x11grab -i ${o.display} -frames:v 1 `
        + `-vf scale=${o.scale}:-1 -f image2pipe -vcodec mjpeg -q:v ${o.quality} - 2>/dev/null`;
    case 'import':
      return `import -window root -resize ${o.scale}x -quality ${o.quality} jpg:- 2>/dev/null`;
    case 'grim':
      return `grim -t jpeg -q ${o.quality} - 2>/dev/null`;

    /* ---- 只能落盘：私有临时目录 + trap 必删 ---- */
    case 'scrot':
      return wrapWithTempCleanup(
        `scrot -o -q ${o.quality} "$d/s.jpg" >/dev/null 2>&1 && cat "$d/s.jpg"`);
    case 'gnome':
      return wrapWithTempCleanup(
        'gnome-screenshot -f "$d/s.png" >/dev/null 2>&1 && cat "$d/s.png"');
    case 'macos':
      return wrapWithTempCleanup(
        'screencapture -x -t jpg "$d/s.jpg" >/dev/null 2>&1 && cat "$d/s.jpg"');

    default:
      throw new Error('未知截屏方式: ' + method);
  }
}

/** 解析探测命令的输出 */
function parseProbeOutput(out) {
  const text = String(out || '');
  const val = (k) => {
    const m = text.match(new RegExp('^' + k + '=(.*)$', 'm'));
    return m ? m[1].trim() : '';
  };

  const os = val('OS') || 'Linux';
  const display = val('DISPLAY');
  const wayland = val('WAYLAND');
  const has = (t) => !!val(t);

  const methods = [];
  if (os === 'Darwin') {
    if (has('screencapture')) methods.push({ id: 'macos', label: 'macOS screencapture' });
  } else if (/^(MINGW|MSYS|CYGWIN|Windows)/i.test(os)) {
    /* Windows 远端暂不支持截屏 */
  } else {
    if (wayland && has('grim')) methods.push({ id: 'grim', label: 'grim (Wayland)' });
    if (has('gnome-screenshot')) methods.push({ id: 'gnome', label: 'gnome-screenshot' });
    if (display && has('ffmpeg')) methods.push({ id: 'ffmpeg', label: 'ffmpeg x11grab' });
    if (display && has('import')) methods.push({ id: 'import', label: 'ImageMagick import' });
    if (display && has('scrot')) methods.push({ id: 'scrot', label: 'scrot' });
  }

  return {
    os,
    display: display || ':0.0',
    wayland,
    tools: {
      ffmpeg: has('ffmpeg'),
      import: has('import'),
      scrot: has('scrot'),
      grim: has('grim'),
      screencapture: has('screencapture'),
      gnome: has('gnome-screenshot'),
    },
    methods,
  };
}

module.exports = {
  SCREEN_TMP_NAMESPACE,
  SCREEN_PROBE_CMD,
  SCREEN_SWEEP_CMD,
  TEMP_FILE_METHODS,
  STDOUT_METHODS,
  screenMethodWritesTemp,
  wrapWithTempCleanup,
  screenCommand,
  parseProbeOutput,
};
