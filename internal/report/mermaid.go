package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/trustgate/internal/graph"
)

// RenderMermaid renders the reachability graph as a Mermaid flowchart.
func RenderMermaid(g graph.Graph) string {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	ids := map[string]string{}
	type classGroup struct {
		ids []string
	}
	classes := map[string]*classGroup{}
	for i, n := range g.Nodes {
		id := fmt.Sprintf("n%d", i)
		ids[n.ID] = id
		fmt.Fprintf(&b, "  %s[\"%s\"]\n", id, mermaidLabel(n.Label))
		cg := classes[n.Type]
		if cg == nil {
			cg = &classGroup{}
			classes[n.Type] = cg
		}
		cg.ids = append(cg.ids, id)
	}
	for _, e := range g.Edges {
		from, okFrom := ids[e.From]
		to, okTo := ids[e.To]
		if !okFrom || !okTo {
			continue
		}
		fmt.Fprintf(&b, "  %s -->|%s| %s\n", from, mermaidLabel(e.Label), to)
	}
	order := make([]string, 0, len(classes))
	for t := range classes {
		order = append(order, t)
	}
	sort.Strings(order)
	style := map[string]string{
		"repository": "fill:#e0e7ff,stroke:#4338ca,color:#111",
		"workflow":   "fill:#f1f5f9,stroke:#475569,color:#111",
		"job":        "fill:#f8fafc,stroke:#64748b,color:#111",
		"subject":    "fill:#fef3c7,stroke:#b45309,color:#111",
		"role":       "fill:#fee2e2,stroke:#b91c1c,color:#111",
		"policy":     "fill:#dcfce7,stroke:#15803d,color:#111",
	}
	for _, t := range order {
		if st, ok := style[t]; ok {
			fmt.Fprintf(&b, "  classDef %s %s\n", t, st)
		}
	}
	for _, t := range order {
		cg := classes[t]
		sort.Strings(cg.ids)
		if _, ok := style[t]; ok {
			fmt.Fprintf(&b, "  class %s %s\n", strings.Join(cg.ids, ","), t)
		}
	}
	return b.String()
}

func mermaidLabel(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\"", "'")
	s = strings.ReplaceAll(s, "|", "/")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	if len(s) > 180 {
		s = s[:177] + "..."
	}
	return s
}
