package fix

import (
	"fmt"
	"strings"
)

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

// unifiedDiff renders a minimal unified diff with 3 lines of context.
// It returns "" when oldText and newText are identical.
func unifiedDiff(oldName, newName, oldText, newText string) string {
	a := splitDiffLines(oldText)
	b := splitDiffLines(newText)
	ops := diffOps(a, b)
	var changeIdxs []int
	for i, op := range ops {
		if op.kind != ' ' {
			changeIdxs = append(changeIdxs, i)
		}
	}
	if len(changeIdxs) == 0 {
		return ""
	}
	const context = 3
	var out strings.Builder
	out.WriteString("--- " + oldName + "\n")
	out.WriteString("+++ " + newName + "\n")

	// Prefix counts for line numbers.
	oldBefore := make([]int, len(ops)+1)
	newBefore := make([]int, len(ops)+1)
	for i, op := range ops {
		oldBefore[i+1] = oldBefore[i]
		newBefore[i+1] = newBefore[i]
		if op.kind != '+' {
			oldBefore[i+1]++
		}
		if op.kind != '-' {
			newBefore[i+1]++
		}
	}

	i := 0
	for i < len(changeIdxs) {
		start := changeIdxs[i] - context
		if start < 0 {
			start = 0
		}
		end := changeIdxs[i] + 1 + context
		j := i + 1
		for j < len(changeIdxs) && changeIdxs[j]-context <= end {
			end = changeIdxs[j] + 1 + context
			j++
		}
		if end > len(ops) {
			end = len(ops)
		}
		oldStart := oldBefore[start] + 1
		newStart := newBefore[start] + 1
		if oldStart > len(a) {
			oldStart = len(a)
		}
		if newStart > len(b) {
			newStart = len(b)
		}
		oldCount := oldBefore[end] - oldBefore[start]
		newCount := newBefore[end] - newBefore[start]
		if oldCount == 0 {
			oldStart--
		}
		if newCount == 0 {
			newStart--
		}
		out.WriteString(fmt.Sprintf("@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount))
		for k := start; k < end; k++ {
			out.WriteByte(ops[k].kind)
			out.WriteString(ops[k].line)
			out.WriteByte('\n')
		}
		i = j
	}
	return out.String()
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return []string{""}
	}
	return strings.Split(s, "\n")
}

func diffOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{'-', a[i]})
			i++
		} else {
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	for i < n {
		ops = append(ops, diffOp{'-', a[i]})
		i++
	}
	for j < m {
		ops = append(ops, diffOp{'+', b[j]})
		j++
	}
	return ops
}
