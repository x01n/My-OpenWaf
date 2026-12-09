package logredact

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

/**
 * DecodeBodyPrefix 解压响应体声明编码的前 limit 字节明文。
 *
 * 访问日志记录的是「用户能读到的内容」：代理在把小响应整体压缩后会把压缩
 * 字节留在内存实体里（`c.Response.SetBodyRaw(encodedBody)`），直接落库只会
 * 得到 gzip/brotli 二进制。这里按 Content-Encoding 解压，并用 LimitReader
 * 把产出钳在预览上限内，避免畸形压缩包把日志链路变成解压炸弹入口。
 *
 * 只处理单层编码。多层编码（如 gzip 套 gzip）在日志预览场景没有实际价值，
 * 遇到时不猜层序，直接返回未采集，由调用方标记截断。
 *
 * @param body     已缓冲的响应体字节，可能处于压缩态。
 * @param encoding Content-Encoding 头原值（大小写与空白不敏感）。
 * @param limit    期望的明文上限，<= 0 视为不可采集。
 * @return 明文前缀；编码不受支持或解压失败时为 nil，false。
 */
func DecodeBodyPrefix(body []byte, encoding string, limit int) ([]byte, bool) {
	if limit <= 0 || len(body) == 0 {
		return nil, false
	}
	src := bytes.NewReader(body)
	var r io.Reader
	var closer io.Closer

	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(src)
		if err != nil {
			return nil, false
		}
		r, closer = zr, zr
	case "deflate":
		// deflate 的声明在现实中分两种：zlib 包装（RFC 1950）与裸 deflate
		// （RFC 1951）。先按规范声明的 zlib 解析，失败再回退裸流——这与
		// 上游解码器处理历史客户端的口径一致。
		zr, err := zlib.NewReader(src)
		if err != nil {
			fr := flate.NewReader(bytes.NewReader(body))
			r, closer = fr, fr
		} else {
			r, closer = zr, zr
		}
	case "br":
		r = brotli.NewReader(src)
	case "zstd":
		zr, err := zstd.NewReader(src)
		if err != nil {
			return nil, false
		}
		// IOReadCloser 每次调用都包一层新的 closer，必须只取一次，
		// 否则 Close 关掉的是第二层，第一层（真正的读端）泄漏。
		rc := zr.IOReadCloser()
		r, closer = rc, rc
	default:
		return nil, false
	}
	if closer != nil {
		defer closer.Close()
	}

	out, err := io.ReadAll(io.LimitReader(r, int64(limit)))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

/**
 * IsIdentityEncoding 判断 Content-Encoding 是否表示未压缩。
 *
 * @param encoding Content-Encoding 头原值。
 * @return 空值或 identity 时为 true。
 */
func IsIdentityEncoding(encoding string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(encoding))
	return trimmed == "" || trimmed == "identity"
}
