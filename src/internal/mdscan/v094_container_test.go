package mdscan

import "testing"

func TestV094PartialListMarkerAfterBlank(t *testing.T) {
	openList := UpdateContainerContext(ContainerContext{}, []byte("1.  ```go"))
	if !CheckPartialOpenFenceLineAfterBlank([]byte("- <client_"), openList, true) {
		t.Fatal("expected '- <client_' (indent 2 < List(4)) to exit open list fence")
	}
	if CheckPartialOpenFenceLineAfterBlank([]byte("1.  x"), openList, true) {
		t.Fatal("expected '1.  x' matching List(4) to stay inside list container")
	}
	openNested := UpdateContainerContext(ContainerContext{}, []byte("- > ```go"))
	if !CheckPartialOpenFenceLineAfterBlank([]byte("- <client_"), openNested, true) {
		t.Fatal("expected '- <client_' missing inner blockquote '>' to exit '- > ```go'")
	}
	if CheckPartialOpenFenceLineAfterBlank([]byte("- > "), openNested, true) {
		t.Fatal("expected '- > ' continuing both list and blockquote to remain open")
	}
}
