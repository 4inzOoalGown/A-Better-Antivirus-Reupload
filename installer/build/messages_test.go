package main

import (
	"bufio"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Setup's words (installer/messages.iss): every message in every language
// aba.iss lists, with the same %1 %2 to fill in, and every message the code
// asks for there.
func TestSetupMessagesInEveryLanguage(t *testing.T) {
	iss, err := os.ReadFile("../aba.iss")
	if err != nil {
		t.Fatal(err)
	}
	var langs []string
	for _, m := range regexp.MustCompile(`(?m)^Name: "(\w+)"; MessagesFile:`).FindAllStringSubmatch(string(iss), -1) {
		langs = append(langs, m[1])
	}
	if len(langs) < 5 {
		t.Fatalf("aba.iss [Languages]: %v", langs)
	}
	f, err := os.Open("../messages.iss")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	msgs := map[string]map[string]string{} // lang -> key -> text
	line := regexp.MustCompile(`^(\w+)\.(\w+)=(.*)$`)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		m := line.FindStringSubmatch(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if m == nil {
			continue
		}
		if msgs[m[1]] == nil {
			msgs[m[1]] = map[string]string{}
		}
		if _, dup := msgs[m[1]][m[2]]; dup {
			t.Errorf("%s.%s twice", m[1], m[2])
		}
		msgs[m[1]][m[2]] = m[3]
	}
	args := func(s string) string {
		a := regexp.MustCompile(`%[1-9]`).FindAllString(s, -1)
		sort.Strings(a)
		return strings.Join(a, " ")
	}
	en := msgs["en"]
	for _, l := range langs {
		for k, v := range en {
			lv, ok := msgs[l][k]
			if !ok {
				t.Errorf("%s.%s missing", l, k)
				continue
			}
			if strings.TrimSpace(lv) == "" {
				t.Errorf("%s.%s is empty", l, k)
			}
			if args(lv) != args(v) {
				t.Errorf("%s.%s fills in %q, English %q", l, k, args(lv), args(v))
			}
		}
		for k := range msgs[l] {
			if _, ok := en[k]; !ok {
				t.Errorf("%s.%s isn't an English message", l, k)
			}
		}
	}
	for _, m := range regexp.MustCompile(`CustomMessage\('(\w+)'\)|\{cm:(\w+)\}`).FindAllStringSubmatch(string(iss), -1) {
		k := m[1] + m[2]
		if _, ok := en[k]; !ok && !strings.HasPrefix(k, "AbaWhat") {
			t.Errorf("aba.iss asks for %s: not in messages.iss", k)
		}
	}
	for _, k := range []string{"AbaWhatRecAlert", "AbaWhatRecBalanced", "AbaWhatRecStrict", "AbaWhatMineAlert", "AbaWhatMineBalanced", "AbaWhatMineStrict"} {
		if _, ok := en[k]; !ok {
			t.Errorf("WhatItDoes needs %s", k)
		}
	}
}
