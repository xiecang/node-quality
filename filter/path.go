package filter

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxFieldPathBytes   = 512
	maxFieldPathSegs    = 32
	maxFieldPatternSize = 1024
	maxTraversalDepth   = 16
	maxTraversalVisits  = 512
)

type pathSegment struct {
	key     string
	index   int
	isIndex bool
}

// parseFieldPath parses cvt-compatible dotted and bracketed config paths such as
// "ws-opts.headers.Host", "alpn[0]", "alpn[-1]", `headers["User-Agent"]`, or "$".
func parseFieldPath(raw string) ([]pathSegment, error) {
	s := strings.TrimSpace(raw)
	if len(s) > maxFieldPathBytes {
		return nil, errors.New("field path exceeds 512 bytes")
	}
	if s == "" || s == "$" {
		return nil, nil
	}
	if strings.HasPrefix(s, "$.") {
		s = s[2:]
	} else if strings.HasPrefix(s, "$[") {
		s = s[1:]
	}
	var segs []pathSegment
	i := 0
	for i < len(s) {
		if len(segs) >= maxFieldPathSegs {
			return nil, errors.New("field path exceeds maximum depth")
		}
		switch s[i] {
		case '.':
			if len(segs) == 0 || i+1 >= len(s) || s[i+1] == '.' || s[i+1] == '[' {
				return nil, fmt.Errorf("invalid dot in field path %q", raw)
			}
			i++
		case '[':
			i++
			for i < len(s) && s[i] == ' ' {
				i++
			}
			if i >= len(s) {
				return nil, fmt.Errorf("unclosed bracket in field path %q", raw)
			}
			if s[i] == '"' || s[i] == '\'' {
				quote := s[i]
				i++
				var b strings.Builder
				closed := false
				for i < len(s) {
					c := s[i]
					if c == '\\' && i+1 < len(s) {
						i++
						b.WriteByte(s[i])
						i++
						continue
					}
					if c == quote {
						closed = true
						i++
						break
					}
					b.WriteByte(c)
					i++
				}
				if !closed {
					return nil, fmt.Errorf("unclosed quote in field path %q", raw)
				}
				for i < len(s) && s[i] == ' ' {
					i++
				}
				if i >= len(s) || s[i] != ']' {
					return nil, fmt.Errorf("expected ']' in field path %q", raw)
				}
				i++
				segs = append(segs, pathSegment{key: b.String()})
			} else {
				start := i
				for i < len(s) && s[i] != ']' {
					i++
				}
				if i >= len(s) {
					return nil, fmt.Errorf("unclosed bracket in field path %q", raw)
				}
				numStr := strings.TrimSpace(s[start:i])
				idx, err := strconv.Atoi(numStr)
				if err != nil {
					return nil, fmt.Errorf("invalid array index %q in field path %q", numStr, raw)
				}
				i++
				segs = append(segs, pathSegment{index: idx, isIndex: true})
			}
		default:
			start := i
			for i < len(s) && s[i] != '.' && s[i] != '[' {
				c := s[i]
				if c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
					return nil, fmt.Errorf("unexpected character %q in field path %q", c, raw)
				}
				i++
			}
			if start == i {
				return nil, fmt.Errorf("empty segment in field path %q", raw)
			}
			segs = append(segs, pathSegment{key: s[start:i]})
		}
	}
	return segs, nil
}

func compileCaseInsensitiveRE(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxFieldPatternSize {
		return nil, errors.New("regex pattern exceeds 1024 bytes")
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex pattern %q: %w", pattern, err)
	}
	return re, nil
}

func lookupField(root any, segs []pathSegment) any {
	cur := root
	for _, seg := range segs {
		if cur == nil {
			return nil
		}
		switch v := cur.(type) {
		case map[string]any:
			if seg.isIndex {
				return nil
			}
			if val, ok := v[seg.key]; ok {
				cur = val
			} else if seg.key == "length" {
				cur = len(v)
			} else {
				return nil
			}
		case map[string]string:
			if seg.isIndex {
				return nil
			}
			if val, ok := v[seg.key]; ok {
				cur = val
			} else if seg.key == "length" {
				cur = len(v)
			} else {
				return nil
			}
		case []any:
			if seg.isIndex {
				idx := seg.index
				if idx < 0 {
					idx += len(v)
				}
				if idx < 0 || idx >= len(v) {
					return nil
				}
				cur = v[idx]
			} else if seg.key == "length" {
				cur = len(v)
			} else {
				return nil
			}
		case []string:
			if seg.isIndex {
				idx := seg.index
				if idx < 0 {
					idx += len(v)
				}
				if idx < 0 || idx >= len(v) {
					return nil
				}
				cur = v[idx]
			} else if seg.key == "length" {
				cur = len(v)
			} else {
				return nil
			}
		case []int:
			if seg.isIndex {
				idx := seg.index
				if idx < 0 {
					idx += len(v)
				}
				if idx < 0 || idx >= len(v) {
					return nil
				}
				cur = v[idx]
			} else if seg.key == "length" {
				cur = len(v)
			} else {
				return nil
			}
		default:
			return nil
		}
	}
	return cur
}

func hasFieldValue(root any, segs []pathSegment) bool {
	visits := 0
	return hasFieldWalk(root, segs, 0, &visits)
}

func hasFieldWalk(cur any, segs []pathSegment, depth int, visits *int) bool {
	if cur == nil || depth > maxTraversalDepth || *visits >= maxTraversalVisits {
		return false
	}
	*visits++
	if len(segs) == 0 {
		return isPresentValue(cur)
	}
	seg := segs[0]
	rest := segs[1:]
	switch v := cur.(type) {
	case map[string]any:
		if seg.isIndex {
			return false
		}
		if val, ok := v[seg.key]; ok {
			return hasFieldWalk(val, rest, depth+1, visits)
		}
		if seg.key == "length" {
			return hasFieldWalk(len(v), rest, depth+1, visits)
		}
		return false
	case map[string]string:
		if seg.isIndex {
			return false
		}
		if val, ok := v[seg.key]; ok {
			return hasFieldWalk(val, rest, depth+1, visits)
		}
		if seg.key == "length" {
			return hasFieldWalk(len(v), rest, depth+1, visits)
		}
		return false
	case []any:
		if seg.isIndex {
			idx := seg.index
			if idx < 0 {
				idx += len(v)
			}
			if idx < 0 || idx >= len(v) {
				return false
			}
			return hasFieldWalk(v[idx], rest, depth+1, visits)
		}
		if seg.key == "length" {
			return hasFieldWalk(len(v), rest, depth+1, visits)
		}
		for _, elem := range v {
			if hasFieldWalk(elem, segs, depth+1, visits) {
				return true
			}
		}
		return false
	case []string:
		if seg.isIndex {
			idx := seg.index
			if idx < 0 {
				idx += len(v)
			}
			if idx < 0 || idx >= len(v) {
				return false
			}
			return hasFieldWalk(v[idx], rest, depth+1, visits)
		}
		if seg.key == "length" {
			return hasFieldWalk(len(v), rest, depth+1, visits)
		}
		return false
	case []int:
		if seg.isIndex {
			idx := seg.index
			if idx < 0 {
				idx += len(v)
			}
			if idx < 0 || idx >= len(v) {
				return false
			}
			return hasFieldWalk(v[idx], rest, depth+1, visits)
		}
		if seg.key == "length" {
			return hasFieldWalk(len(v), rest, depth+1, visits)
		}
		return false
	default:
		return false
	}
}

func isPresentValue(v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case string:
		return val != ""
	case bool:
		return val
	case int:
		return val != 0
	case int64:
		return val != 0
	case float64:
		return val != 0
	case map[string]any:
		return len(val) > 0
	case map[string]string:
		return len(val) > 0
	case []any:
		return len(val) > 0
	case []string:
		return len(val) > 0
	case []int:
		return len(val) > 0
	default:
		return true
	}
}

func matchField(root any, segs []pathSegment, re *regexp.Regexp) bool {
	if re == nil {
		return false
	}
	visits := 0
	return matchFieldWalk(root, segs, re, 0, &visits)
}

func matchFieldWalk(cur any, segs []pathSegment, re *regexp.Regexp, depth int, visits *int) bool {
	if cur == nil || depth > maxTraversalDepth || *visits >= maxTraversalVisits {
		return false
	}
	*visits++
	if len(segs) > 0 {
		seg := segs[0]
		rest := segs[1:]
		switch v := cur.(type) {
		case map[string]any:
			if seg.isIndex {
				return false
			}
			if val, ok := v[seg.key]; ok {
				return matchFieldWalk(val, rest, re, depth+1, visits)
			}
			if seg.key == "length" {
				return matchFieldWalk(len(v), rest, re, depth+1, visits)
			}
			return false
		case map[string]string:
			if seg.isIndex {
				return false
			}
			if val, ok := v[seg.key]; ok {
				return matchFieldWalk(val, rest, re, depth+1, visits)
			}
			if seg.key == "length" {
				return matchFieldWalk(len(v), rest, re, depth+1, visits)
			}
			return false
		case []any:
			if seg.isIndex {
				idx := seg.index
				if idx < 0 {
					idx += len(v)
				}
				if idx < 0 || idx >= len(v) {
					return false
				}
				return matchFieldWalk(v[idx], rest, re, depth+1, visits)
			}
			if seg.key == "length" {
				return matchFieldWalk(len(v), rest, re, depth+1, visits)
			}
			for _, elem := range v {
				if matchFieldWalk(elem, segs, re, depth+1, visits) {
					return true
				}
			}
			return false
		case []string:
			if seg.isIndex {
				idx := seg.index
				if idx < 0 {
					idx += len(v)
				}
				if idx < 0 || idx >= len(v) {
					return false
				}
				return matchFieldWalk(v[idx], rest, re, depth+1, visits)
			}
			if seg.key == "length" {
				return matchFieldWalk(len(v), rest, re, depth+1, visits)
			}
			return false
		case []int:
			if seg.isIndex {
				idx := seg.index
				if idx < 0 {
					idx += len(v)
				}
				if idx < 0 || idx >= len(v) {
					return false
				}
				return matchFieldWalk(v[idx], rest, re, depth+1, visits)
			}
			if seg.key == "length" {
				return matchFieldWalk(len(v), rest, re, depth+1, visits)
			}
			return false
		default:
			return false
		}
	}

	switch v := cur.(type) {
	case string:
		return re.MatchString(v)
	case bool:
		return re.MatchString(strconv.FormatBool(v))
	case int:
		return re.MatchString(strconv.Itoa(v))
	case int64:
		return re.MatchString(strconv.FormatInt(v, 10))
	case float64:
		return re.MatchString(strconv.FormatFloat(v, 'f', -1, 64))
	case map[string]any:
		for _, val := range v {
			if matchFieldWalk(val, nil, re, depth+1, visits) {
				return true
			}
		}
		return false
	case map[string]string:
		for _, val := range v {
			if re.MatchString(val) {
				return true
			}
		}
		return false
	case []any:
		for _, elem := range v {
			if matchFieldWalk(elem, nil, re, depth+1, visits) {
				return true
			}
		}
		return false
	case []string:
		for _, elem := range v {
			if re.MatchString(elem) {
				return true
			}
		}
		return false
	case []int:
		for _, elem := range v {
			if re.MatchString(strconv.Itoa(elem)) {
				return true
			}
		}
		return false
	default:
		return re.MatchString(fmt.Sprint(v))
	}
}
