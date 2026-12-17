package scan

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

type pnpmGlobAtom struct {
	pattern  string
	class    *regexp.Regexp
	operator byte
	choices  [][]pnpmGlobAtom
}

func parsePNPMExtglob(component string) ([]pnpmGlobAtom, error) {
	if len(component) > 255 {
		return nil, errors.New("pnpm extglob component exceeds the size limit")
	}
	index := 0
	var parse func(int) ([]pnpmGlobAtom, error)
	parse = func(depth int) ([]pnpmGlobAtom, error) {
		if depth > 8 {
			return nil, errors.New("pnpm extglob exceeds the nesting limit")
		}
		var atoms []pnpmGlobAtom
		for index < len(component) {
			ch := component[index]
			if ch == '|' || ch == ')' {
				break
			}
			if index+1 < len(component) && component[index+1] == '(' && strings.ContainsRune("@?+*!", rune(ch)) {
				index += 2
				group := pnpmGlobAtom{operator: ch}
				for {
					choice, err := parse(depth + 1)
					if err != nil {
						return nil, err
					}
					group.choices = append(group.choices, choice)
					if index == len(component) {
						return nil, errors.New("unclosed pnpm extglob")
					}
					index++
					if component[index-1] == ')' {
						break
					}
				}
				atoms = append(atoms, group)
				continue
			}
			end := index + 1
			switch ch {
			case '[':
				var err error
				end, err = pnpmGlobClassEnd(component, end)
				if err != nil {
					return nil, err
				}
			case '(':
				return nil, errors.New("invalid pnpm extglob group")
			}
			pattern := component[index:end]
			atom := pnpmGlobAtom{pattern: pattern}
			if ch == '[' && strings.Contains(pattern, "[:") {
				class, err := regexp.Compile("^" + pattern + "$")
				if err != nil {
					return nil, err
				}
				atom.class = class
			} else if _, err := path.Match(pattern, ""); err != nil {
				return nil, err
			}
			atoms = append(atoms, atom)
			index = end
		}
		return atoms, nil
	}
	atoms, err := parse(0)
	if err != nil {
		return nil, err
	}
	if index != len(component) {
		return nil, errors.New("invalid pnpm extglob delimiter")
	}
	return atoms, nil
}

func pnpmGlobClassEnd(component string, start int) (int, error) {
	for index := start; index < len(component); index++ {
		if strings.HasPrefix(component[index:], "[:") {
			end := strings.Index(component[index+2:], ":]")
			if end < 0 {
				break
			}
			index += end + 3
			continue
		}
		if component[index] == ']' {
			return index + 1, nil
		}
	}
	return 0, errors.New("unclosed pnpm glob character class")
}

func matchPNPMExtglob(atoms []pnpmGlobAtom, name string) bool {
	type position struct {
		atom  *pnpmGlobAtom
		start int
	}
	memo := make(map[position][]bool)
	var matchAtom func(*pnpmGlobAtom, int) []bool
	matchSequence := func(sequence []pnpmGlobAtom, start int) []bool {
		ends := make([]bool, len(name)+1)
		ends[start] = true
		for index := range sequence {
			next := make([]bool, len(name)+1)
			for offset, reachable := range ends {
				if reachable {
					for end, matched := range matchAtom(&sequence[index], offset) {
						next[end] = next[end] || matched
					}
				}
			}
			ends = next
		}
		return ends
	}
	matchAtom = func(atom *pnpmGlobAtom, start int) []bool {
		key := position{atom, start}
		if cached, ok := memo[key]; ok {
			return cached
		}
		ends := make([]bool, len(name)+1)
		if atom.operator == 0 {
			switch {
			case atom.pattern == "*":
				for end := start; end <= len(name); end++ {
					ends[end] = true
				}
			case start < len(name) && atom.class != nil:
				ends[start+1] = atom.class.MatchString(name[start : start+1])
			case start < len(name):
				ends[start+1], _ = path.Match(atom.pattern, name[start:start+1])
			}
		} else {
			one := func(offset int) {
				for _, choice := range atom.choices {
					for end, matched := range matchSequence(choice, offset) {
						ends[end] = ends[end] || matched
					}
				}
			}
			one(start)
			switch atom.operator {
			case '!':
				// pnpm treats the group as a negative lookahead from the
				// current offset, even when another token follows it.
				allowed := !slices.Contains(ends[start:], true)
				for end := start; end <= len(name); end++ {
					ends[end] = allowed
				}
			case '?':
				ends[start] = true
			case '*', '+':
				for end := start + 1; end <= len(name); end++ {
					if ends[end] {
						one(end)
					}
				}
				if atom.operator == '*' {
					ends[start] = true
				}
			}
		}
		memo[key] = ends
		return ends
	}
	return matchSequence(atoms, 0)[len(name)]
}
