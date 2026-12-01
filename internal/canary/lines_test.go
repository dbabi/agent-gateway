package canary

// numbered is what the numbered view keeps of p after h, from the place in the line l, read a byte at a time with no
// skip: the full pass that FuzzScan checks a Set's skips against.
func numbered(h, p []byte, l *line) []byte {
	for _, b := range p {
		if inAlphabet(b) {
			h = append(h, b)
		}
		h = h[:len(h)-l.number(b)]
	}
	return h
}
