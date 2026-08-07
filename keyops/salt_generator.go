package keyops

import (
	"strconv"
	"time"
)

type SaltGenerator func() []byte

var (
	UNIX_SECONDS_SALT_GENERATOR SaltGenerator = func() []byte { return []byte(strconv.Itoa(int(time.Now().Unix()))) }
)
