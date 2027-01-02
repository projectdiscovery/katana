package utils

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGraphQLOperations(t *testing.T) {
	t.Run("graphql-tag keeps the source text", func(t *testing.T) {
		body := `var a={kind:"Document",definitions:[]};a.loc.source={body:"query milestone($id: MilestoneID!, $first: Int) {\n  milestone(id: $id) {\n    id\n    title\n  }\n}\n",name:"GraphQL request"};r.p="/api/graphql"`
		operations := GraphQLOperations(body)
		require.Len(t, operations, 1)
		require.Equal(t, "milestone", operations[0].Name)
		require.Equal(t, "query milestone($id: MilestoneID!, $first: Int) {\n  milestone(id: $id) {\n    id\n    title\n  }\n}", operations[0].Query)
		require.Equal(t, map[string]any{"id": "1", "first": 1}, operations[0].Variables)
	})

	t.Run("plain strings, template parts and fragments", func(t *testing.T) {
		body := "C.graphQLRequest(\"\\n  query FollowStatus($login: String) {\\n    user(login: $login) { ...UserParts }\\n  }\"),f=\"fragment UserParts on User { id login }\"," +
			"q({query:x([\"\\n      query checkProgram($userId: String!, $ids: [ID!]) {\\n        get(id: $userId) { id }\\n      }\"])})," +
			"m(\"mutation DeleteUser($id: ID!) { deleteUser(id: $id) }\"),s('subscription OnChat { chat { id } }')"
		operations := GraphQLOperations(body)
		require.Len(t, operations, 2, "mutations and subscriptions are left out")
		require.Equal(t, "FollowStatus", operations[0].Name)
		require.Equal(t, "query FollowStatus($login: String) {\n    user(login: $login) { ...UserParts }\n  }\nfragment UserParts on User { id login }", operations[0].Query)
		require.Equal(t, map[string]any{"login": "katana"}, operations[0].Variables)
		require.Equal(t, "checkProgram", operations[1].Name)
		require.Equal(t, map[string]any{"userId": "katana", "ids": []any{"1"}}, operations[1].Variables)
	})

	t.Run("a query whose fragment is not in the script is left out", func(t *testing.T) {
		require.Empty(t, GraphQLOperations(`x("query Missing { a { ...Gone } }")`))
	})

	t.Run("each query once, unbalanced text is not a query", func(t *testing.T) {
		require.Len(t, GraphQLOperations(`a("query Twice { a }"),b("query Twice { a }"),c("query Cut { a { b }")`), 1)
	})

	t.Run("a graphql-tag loader body after #import lines", func(t *testing.T) {
		operations := GraphQLOperations(`x("#import \"./parts.graphql\"\nquery Imported { a }")`)
		require.Len(t, operations, 1)
		require.Equal(t, "Imported", operations[0].Name)
	})

	t.Run("leading and trailing comments do not hide a query", func(t *testing.T) {
		operations := GraphQLOperations("q(`\n# viewer {\nquery Viewer { viewer { id } }\n`)")
		require.Len(t, operations, 1)
		require.Equal(t, "Viewer", operations[0].Name)

		operations = GraphQLOperations("q(\"query Trailing { a }\n# trailing comment\")")
		require.Len(t, operations, 1)
		require.Equal(t, "Trailing", operations[0].Name)
	})

	t.Run("a fragment before the query in one document keeps the query", func(t *testing.T) {
		operations := GraphQLOperations("gql`fragment UserFields on User { id }\nquery GetUser { user { ...UserFields } }`")
		require.Len(t, operations, 1)
		require.Equal(t, "GetUser", operations[0].Name)
		require.Contains(t, operations[0].Query, "fragment UserFields on User { id }")
		require.Contains(t, operations[0].Query, "query GetUser { user { ...UserFields } }")
	})

	t.Run("template literals and interpolations keep the query", func(t *testing.T) {
		operations := GraphQLOperations("gql`query Plain { id }`")
		require.Len(t, operations, 1)
		require.Equal(t, "Plain", operations[0].Name)

		operations = GraphQLOperations("gql`${fragments}\nquery GetUser { user { id } }`")
		require.Len(t, operations, 1)
		require.Equal(t, "GetUser", operations[0].Name)
		require.Equal(t, "query GetUser { user { id } }", operations[0].Query)
	})

	t.Run("a query quoted inside another query is not a second operation", func(t *testing.T) {
		operations := GraphQLOperations("gql`query Search { search(text: \"query Foo { a }\") { id } }`")
		require.Len(t, operations, 1)
		require.Equal(t, "Search", operations[0].Name)
	})

	t.Run("repeated query literals expand shared fragments once", func(t *testing.T) {
		chunk := strings.Repeat("a ", 15<<10)
		var b strings.Builder
		for i := range 7 {
			fmt.Fprintf(&b, "f(\"fragment F%d on U { %s ...F%d }\"),", i, chunk, i+1)
		}
		b.WriteString(`f("fragment F7 on U { id }"),`)
		for range 2000 {
			b.WriteString(`q("query Q { ...F0 }"),`)
		}
		done := make(chan []GraphQLOperation, 1)
		go func() { done <- GraphQLOperations(b.String()) }()
		select {
		case operations := <-done:
			require.Len(t, operations, 1)
			require.Contains(t, operations[0].Query, "fragment F0")
		case <-time.After(2 * time.Second):
			t.Fatal("repeated query literals rescanned shared fragments")
		}
	})

	t.Run("matches inside a string already read are not read again", func(t *testing.T) {
		body := strings.Repeat(`\"query a`, 1<<17)
		done := make(chan []GraphQLOperation, 1)
		go func() { done <- GraphQLOperations(body) }()
		select {
		case operations := <-done:
			require.Empty(t, operations)
		case <-time.After(10 * time.Second):
			t.Fatal("each escaped quote rescanned the document window")
		}
	})

	t.Run("a comment before a query stops at its own quote", func(t *testing.T) {
		body := strings.Repeat("\"#", 1<<19) + "\nquery a { id }\""
		done := make(chan []GraphQLOperation, 1)
		go func() { done <- GraphQLOperations(body) }()
		select {
		case operations := <-done:
			require.Len(t, operations, 1)
			require.Equal(t, "a", operations[0].Name)
		case <-time.After(30 * time.Second):
			t.Fatal("each quote in a comment rescanned to the end of the body")
		}
	})

	t.Run("matches in a long unbalanced literal do not reread their window", func(t *testing.T) {
		block := strings.Repeat(`\"query a{`, (64<<10)/10) + `"`
		body := strings.Repeat(block, 32)
		done := make(chan []GraphQLOperation, 1)
		go func() { done <- GraphQLOperations(body) }()
		select {
		case operations := <-done:
			require.Empty(t, operations)
		case <-time.After(10 * time.Second):
			t.Fatal("each match in an unbalanced literal reread its document window")
		}
	})

	t.Run("a stray quote after the reread budget hides no other quote's query", func(t *testing.T) {
		block := strings.Repeat(`\"query a{`, (64<<10)/10) + `"`
		body := strings.Repeat(block, 32) + `;x('a \"query X { a');z('query Z { c }');y("query Y { b }")`
		operations := GraphQLOperations(body)
		var names []string
		for _, operation := range operations {
			names = append(names, operation.Name)
		}
		require.ElementsMatch(t, []string{"Z", "Y"}, names)
	})
}

func TestGraphQLOperationsDecodedOperationName(t *testing.T) {
	operations := GraphQLOperations(`q("query Q\u0078 { a } mutation Q { b }")`)
	require.Len(t, operations, 1)
	require.Equal(t, "Qx", operations[0].Name)
	require.Equal(t, "query Qx { a } mutation Q { b }", operations[0].Query)
}

func TestGraphQLOperationsDirectiveArguments(t *testing.T) {
	const doc = "fragment F on Query @d(arg: [query Q]) { id } query Real { ...F } mutation Q { b }"
	operations := GraphQLOperations(`q("` + doc + `")`)
	require.Len(t, operations, 1)
	require.Equal(t, "Real", operations[0].Name)

	const frag = "query Real @d(arg: [fragment G on T { x }]) { ...G }"
	require.Empty(t, graphqlFragmentDefinitions(frag, frag))
}

func TestGraphQLOperationsNestedFragmentDefinitions(t *testing.T) {
	const nested = "fragment Outer on U { fragment Inner on U { id } }"
	defs := graphqlFragmentDefinitions(nested, nested)
	require.Len(t, defs, 1)
	require.Equal(t, "Outer", defs[0].name)

	const n = 4000
	literal := strings.Repeat("fragment a on {", n) + strings.Repeat("}", n)
	body := strings.Repeat(`f("`+literal+`"),`, 40) + `q("query Q { a }")`
	done := make(chan []GraphQLOperation, 1)
	go func() { done <- GraphQLOperations(body) }()
	select {
	case operations := <-done:
		require.Len(t, operations, 1)
	case <-time.After(10 * time.Second):
		t.Fatal("nested fragment headers took quadratic time")
	}
}

func TestGraphQLOperationsRepeatedFailedFragmentExpansion(t *testing.T) {
	chunk := strings.Repeat("a ", 30<<10)
	var b strings.Builder
	for i := range 12 {
		fmt.Fprintf(&b, "f(\"fragment F%d on U { %s ...F%d }\"),", i, chunk, i+1)
	}
	b.WriteString(`f("fragment F12 on U { id }"),`)
	for i := range 1000 {
		fmt.Fprintf(&b, `q("query Q%d { ...F0 }"),`, i)
	}
	b.WriteString(`f("fragment Good on U { id }"),q("query GoodQ { u { ...Good } }")`)
	done := make(chan []GraphQLOperation, 1)
	go func() { done <- GraphQLOperations(b.String()) }()
	select {
	case operations := <-done:
		require.Len(t, operations, 1)
		require.Equal(t, "GoodQ", operations[0].Name)
		require.Contains(t, operations[0].Query, "fragment Good")
	case <-time.After(2 * time.Second):
		t.Fatal("distinct oversized fragment expansions were not bounded")
	}
}

func TestGraphQLOperationsCachedFailureWithLocalFragment(t *testing.T) {
	body := `f("fragment B on U { ...Missing }"),f("fragment C on U { ...B }"),q("query Q0 { ...C }"),q("query Q1 { ...C } fragment B on U { id }")`
	operations := GraphQLOperations(body)
	require.Len(t, operations, 1)
	require.Equal(t, "Q1", operations[0].Name)
	require.Contains(t, operations[0].Query, "fragment C on U { ...B }")
	require.NotContains(t, operations[0].Query, "Missing")
}

func TestWithFragmentsChargesBeforeCachedFailure(t *testing.T) {
	fragments := map[string]string{
		"H0":  strings.Repeat("a ", 30<<10),
		"H1":  strings.Repeat("b ", 30<<10),
		"Big": strings.Repeat("c ", 30<<10),
		"Bad": "fragment Bad on U { ...Missing }",
	}
	failed := map[string]bool{}
	_, ok, charged := withFragments("query Seed { ...Bad }", fragments, failed)
	require.False(t, ok)
	require.Positive(t, charged)
	require.True(t, failed["Bad"])

	for _, tc := range []struct {
		query   string
		earlier []string
	}{
		{query: "query Q0 { ...Big ...Bad }", earlier: []string{"Big"}},
		{query: "query Q1 { ...H0 ...H1 ...Bad }", earlier: []string{"H0", "H1"}},
	} {
		_, ok, charged = withFragments(tc.query, fragments, failed)
		require.False(t, ok)
		want := len(tc.query)
		for _, name := range tc.earlier {
			want += len(fragments[name]) + 1
		}
		require.Equal(t, want, charged, tc.query)
	}
}

func TestGraphQLOperationsReadsDocumentSyntax(t *testing.T) {
	t.Run("fragment defined in the same document", func(t *testing.T) {
		operations := GraphQLOperations(`q("query Q { viewer { ...F } } fragment F on User { id }")`)
		require.Len(t, operations, 1)
		require.Equal(t, "query Q { viewer { ...F } } fragment F on User { id }", operations[0].Query)
	})
	t.Run("literal holding several fragments", func(t *testing.T) {
		operations := GraphQLOperations(`f("fragment A on U { id } fragment B on U { name }"),q("query Q { u { ...A ...B } }")`)
		require.Len(t, operations, 1)
		require.Equal(t, "query Q { u { ...A ...B } }\nfragment A on U { id }\nfragment B on U { name }", operations[0].Query)
	})
	t.Run("a literal with an unused fragment appends only the used one", func(t *testing.T) {
		operations := GraphQLOperations(`f("fragment A on U { id } fragment B on U { name }"),q("query Q { u { ...A } }")`)
		require.Len(t, operations, 1)
		require.Equal(t, "query Q { u { ...A } }\nfragment A on U { id }", operations[0].Query)
	})
	t.Run("nested fragments follow transitive spreads", func(t *testing.T) {
		body := `f("fragment A on User { ...B ... on User { id } }"),g("fragment B on User { login }"),q("query Nested { viewer { ...A } }")`
		operations := GraphQLOperations(body)
		require.Len(t, operations, 1)
		require.Contains(t, operations[0].Query, "fragment A on User { ...B ... on User { id } }")
		require.Contains(t, operations[0].Query, "fragment B on User { login }")
	})
	t.Run("braces and spreads inside strings", func(t *testing.T) {
		require.Len(t, GraphQLOperations(`q('query Q { search(text: "}") { id } }')`), 1)
		require.Len(t, GraphQLOperations(`q('query Q { search(text: "...Missing") { id } }')`), 1)
		require.Len(t, GraphQLOperations(`q('query Q { a # ...Missing }\n }')`), 1)
	})
	t.Run("javascript escapes", func(t *testing.T) {
		for script, want := range map[string]string{
			`q('query Q { user(id: "\x31") { id } }')`:             `query Q { user(id: "1") { id } }`,
			`q('query Q { search(text: "\u{1F600}") { id } }')`:    "query Q { search(text: \"\U0001F600\") { id } }",
			`q('query Q { search(text: "\uD83D\uDE00") { id } }')`: "query Q { search(text: \"\U0001F600\") { id } }",
		} {
			operations := GraphQLOperations(script)
			require.Len(t, operations, 1, script)
			require.Equal(t, want, operations[0].Query, script)
		}
	})
	t.Run("variables", func(t *testing.T) {
		operations := GraphQLOperations(`q("query Q($ids: [[ID!]!]!, $filter: Filter = {active: true}, $first: Int!) { nodes(ids: $ids, filter: $filter, first: $first) { id } }")`)
		require.Len(t, operations, 1)
		require.Equal(t, map[string]any{"ids": []any{[]any{"1"}}, "first": 1}, operations[0].Variables)
	})
	t.Run("float and boolean placeholders keep their types", func(t *testing.T) {
		operations := GraphQLOperations(`q("query Q($rate: Float, $ok: Boolean, $filter: Filter = {active: true}) { items(rate: $rate, ok: $ok, filter: $filter) { id } }")`)
		require.Len(t, operations, 1)
		require.Equal(t, map[string]any{"rate": 1.5, "ok": true}, operations[0].Variables)
	})
	t.Run("fragment expansion is bounded", func(t *testing.T) {
		chunk := strings.Repeat("a ", 30<<10)
		var b strings.Builder
		for i := range 12 {
			fmt.Fprintf(&b, "f(\"fragment F%d on U { %s ...F%d }\"),", i, chunk, i+1)
		}
		b.WriteString(`f("fragment F12 on U { id }"),q("query Q { ...F0 }")`)
		require.Empty(t, GraphQLOperations(b.String()))
	})
	t.Run("assembled documents and total query text are bounded", func(t *testing.T) {
		var body strings.Builder
		body.WriteString(`var f="fragment F on Query { ` + strings.Repeat("a ", 30<<10) + `}";`)
		for i := range 2000 {
			fmt.Fprintf(&body, `q("query Q%d { x { ...F } }");`, i)
		}
		operations := GraphQLOperations(body.String())
		require.NotEmpty(t, operations)
		require.Less(t, len(operations), 2000)
		total := 0
		for _, operation := range operations {
			require.LessOrEqual(t, len(operation.Query), maxGraphQLQueryLen)
			total += len(operation.Query)
		}
		require.LessOrEqual(t, total, maxGraphQLOperationsLen)
	})
	t.Run("a document at the literal limit is kept", func(t *testing.T) {
		prefix, suffix := `query Limit { a(`, `) }`
		content := prefix + strings.Repeat("x", maxGraphQLDocumentLen-len(prefix)-len(suffix)) + suffix
		require.Len(t, content, maxGraphQLDocumentLen)
		require.Len(t, GraphQLOperations(`q("`+content+`")`), 1)
	})
	t.Run("an unmatched quote does not hide queries in other quote types", func(t *testing.T) {
		body := "// users' query helper\nconst q = \"query GetUser { user { id } }\";"
		operations := GraphQLOperations(body)
		require.Len(t, operations, 1)
		require.Equal(t, "GetUser", operations[0].Name)
	})
	t.Run("a fragment field named query is not emitted as an operation", func(t *testing.T) {
		body := `f("fragment SearchFields on SearchResult {\n query\n totalCount\n}")`
		require.Empty(t, GraphQLOperations(body))
	})
}

func TestGraphQLOperationsReviewCases(t *testing.T) {
	names := func(operations []GraphQLOperation) []string {
		var out []string
		for _, operation := range operations {
			out = append(out, operation.Name)
		}
		return out
	}
	t.Run("a literal starting with # before a query does not hide it", func(t *testing.T) {
		body := `document.querySelector("#app");q("\nquery GetUser { user { id } }")`
		require.Equal(t, []string{"GetUser"}, names(GraphQLOperations(body)))
	})
	t.Run("an apostrophe in a comment does not pair with a later quote", func(t *testing.T) {
		body := "// users' query helper\nconst a = \"query GetUser { user { id } }\";\nconst b = 'query ListUsers { users { id } }';"
		require.ElementsMatch(t, []string{"GetUser", "ListUsers"}, names(GraphQLOperations(body)))
	})
	t.Run("a query with an interpolated argument value is left out", func(t *testing.T) {
		body := "gql`query GetUser { user(id: ${id}) { id } }`; gql`query ListUsers { users { ...F } } ${F}`; gql`fragment F on User { id }`"
		require.Equal(t, []string{"ListUsers"}, names(GraphQLOperations(body)))
	})
	t.Run("every named query in one literal is sent", func(t *testing.T) {
		body := `q("query ListUsers { users { id } }\nquery GetUser($id: ID!) { user(id: $id) { id } }")`
		operations := GraphQLOperations(body)
		require.Equal(t, []string{"ListUsers", "GetUser"}, names(operations))
		require.Empty(t, operations[0].Variables)
		require.Equal(t, map[string]any{"id": "1"}, operations[1].Variables)
		require.Equal(t, operations[0].Query, operations[1].Query)
	})
	t.Run("a UUID variable gets a UUID", func(t *testing.T) {
		operations := GraphQLOperations(`q("query Q($a: UUID, $b: GUID!, $c: UserID) { q(a: $a, b: $b, c: $c) { id } }")`)
		require.Len(t, operations, 1)
		nilUUID := "00000000-0000-0000-0000-000000000000"
		require.Equal(t, map[string]any{"a": nilUUID, "b": nilUUID, "c": "1"}, operations[0].Variables)
	})
}

func TestGraphQLEndpoint(t *testing.T) {
	endpoint, ok := GraphQLEndpoint(`fetch("https://api.example.com/v2/graphql",{}),u="/gql"`)
	require.True(t, ok)
	require.Equal(t, "https://api.example.com/v2/graphql", endpoint, "an absolute endpoint wins")
	endpoint, ok = GraphQLEndpoint(`u="/gql";fetch("https://api.example.com/v2/graphql",{})`)
	require.True(t, ok)
	require.Equal(t, "https://api.example.com/v2/graphql", endpoint, "an absolute endpoint wins even when a relative one comes first")
	endpoint, ok = GraphQLEndpoint(`r.uri="/api/graphql"`)
	require.True(t, ok)
	require.Equal(t, "/api/graphql", endpoint)
	endpoint, ok = GraphQLEndpoint("fetch(`/api/graphql`)")
	require.True(t, ok)
	require.Equal(t, "/api/graphql", endpoint)
	for _, want := range []string{
		"/graphql/",
		"/graphql?client=web",
		"https://api.example.com/graphql?v=2",
		"/api/graphql/",
		"/api/graphql?client=web",
		"../api/graphql",
		"//api.example.com/graphql",
		"/api/GraphQL",
	} {
		endpoint, ok = GraphQLEndpoint(`u="` + want + `"`)
		require.True(t, ok, want)
		require.Equal(t, want, endpoint)
	}
	for script, want := range map[string]string{
		"fetch(`${base}/graphql`,{})":      "/graphql",
		"uri: `${API_URL}/api/graphql`,\n": "/api/graphql",
	} {
		endpoint, ok = GraphQLEndpoint(script)
		require.True(t, ok, script)
		require.Equal(t, want, endpoint)
	}
	for _, nonEndpoint := range []string{
		`import("./graphql-utils.js"),t="graphql"`,
		`headers: {"Content-Type": "application/graphql"}`,
		`import client from "./graphql"`,
		`const client = require("./src/graphql")`,
	} {
		_, ok = GraphQLEndpoint(nonEndpoint)
		require.False(t, ok, nonEndpoint)
	}
}

// scriptLiteral spells doc as a JavaScript string literal call
func scriptLiteral(doc string) string {
	return `q("` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", `\r`, "\n", `\n`).Replace(doc) + `")`
}

func TestGraphQLOperationsOnlyDefinitionsStartQueries(t *testing.T) {
	for name, doc := range map[string]string{
		"fragment named query":      "fragment query on Mutation { b } mutation on { ...query }",
		"byte order mark":           "fragment\uFEFF query on Mutation { b } mutation on { ...query }",
		"byte order mark after":     "fragment \uFEFFquery on Mutation { b } mutation on { ...query }",
		"block string escape":       "fragment F on T { a } \"\"\"\\\\\"\"\" query M { b } \"\"\" mutation M { c }",
		"lone carriage return":      "fragment F on T { a } mutation M # c\r{\n query Q }",
		"query after another name":  "fragment F on T { a } mutation query on { b }",
		"query after a field value": "fragment F on T { a } mutation M($v: Int = 1) query on { b }",
	} {
		t.Run(name, func(t *testing.T) {
			require.Empty(t, topLevelQueries(graphqlSyntax(doc)))
			require.Empty(t, GraphQLOperations(scriptLiteral(doc)))
		})
	}

	t.Run("real queries still start after a definition", func(t *testing.T) {
		operations := GraphQLOperations(scriptLiteral("fragment query on Query { id } query Real { ...query } query Two { f(a: \"\"\"\\\"\"\" x\"\"\") }"))
		require.Len(t, operations, 2)
		require.Equal(t, "Real", operations[0].Name)
		require.Equal(t, "Two", operations[1].Name)
	})

	t.Run("a comment ends at a lone carriage return", func(t *testing.T) {
		operations := GraphQLOperations(scriptLiteral("fragment F on T { a } # c\rquery Q { ...F }"))
		require.Len(t, operations, 1)
		require.Equal(t, "Q", operations[0].Name)
	})
}

func TestGraphQLOperationsChargeRepeatedQueries(t *testing.T) {
	big := `q("query a{a ` + strings.Repeat("x", 60<<10) + `}");`
	body := strings.Repeat(big, (4<<20)/len(big)+2) + `q("query b{b}");`
	for _, operation := range GraphQLOperations(body) {
		require.NotEqual(t, "b", operation.Name, "repeats are charged to the total")
	}
}
