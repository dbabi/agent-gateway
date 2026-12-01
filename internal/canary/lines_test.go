package canary

// numbered and dumped are what the numbered and dump views keep of p after h, from the place in the line l, read a
// byte at a time as a Set's pass reads them: for the white-box checks in canary_test.go.
func numbered(h, p []byte, l *line) []byte {
	for _, b := range p {
		if inAlphabet(b) {
			h = append(h, b)
		}
		h = h[:len(h)-l.number(b)]
	}
	return h
}

func dumped(h, p []byte, l *line) []byte {
	for _, b := range p {
		if l.reads(b) {
			h = l.dump(h, b)
		}
	}
	return h
}
