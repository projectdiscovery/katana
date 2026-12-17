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
		require.Equal(t, "query Q { u { ...A ...B } }\nfragment A on U { id } fragment B on U { name }", operations[0].Query)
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
	t.Run("fragment expansion is bounded", func(t *testing.T) {
		chunk := strings.Repeat("a ", 30<<10)
		var b strings.Builder
		for i := range 12 {
			fmt.Fprintf(&b, "f(\"fragment F%d on U { %s ...F%d }\"),", i, chunk, i+1)
		}
		b.WriteString(`f("fragment F12 on U { id }"),q("query Q { ...F0 }")`)
		require.Empty(t, GraphQLOperations(b.String()))
	})
}

func TestGraphQLEndpoint(t *testing.T) {
	endpoint, ok := GraphQLEndpoint(`fetch("https://api.example.com/v2/graphql",{}),u="/gql"`)
	require.True(t, ok)
	require.Equal(t, "https://api.example.com/v2/graphql", endpoint, "an absolute endpoint wins")
	endpoint, ok = GraphQLEndpoint(`r.uri="/api/graphql"`)
	require.True(t, ok)
	require.Equal(t, "/api/graphql", endpoint)
	for _, want := range []string{"/graphql/", "/graphql?client=web", "https://api.example.com/graphql?v=2"} {
		endpoint, ok = GraphQLEndpoint(`u="` + want + `"`)
		require.True(t, ok, want)
		require.Equal(t, want, endpoint)
	}
	_, ok = GraphQLEndpoint(`import("./graphql-utils.js"),t="graphql"`)
	require.False(t, ok)
}
