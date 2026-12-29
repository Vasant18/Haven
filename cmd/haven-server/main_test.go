package main

import (
	"strings"
	"testing"

	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/ledger"
)

const hostile = "x\r\x1b[2K\u202e\u2800\u200b\u0085y"

func TestLedgerLineLeavesNothingHidden(t *testing.T) {
	line := ledgerLine(ledger.Record{Seq: 1, Kind: "note", Body: []byte(`{"says":"` + hostile + `"}`), Evidence: []ledger.Ref{{Name: hostile, Size: 3}}})
	if strings.ContainsAny(line, "\r\x1b\u202e\u2800\u200b\u0085") {
		t.Errorf("%q holds a hidden character", line)
	}
}

func TestAssetLineLeavesNothingHidden(t *testing.T) {
	line := assetLine(asset.Asset{Name: "a", Host: hostile, Path: "/" + hostile})
	if strings.ContainsAny(line, "\r\x1b\u202e\u2800\u200b\u0085") {
		t.Errorf("%q holds a hidden character", line)
	}
}
