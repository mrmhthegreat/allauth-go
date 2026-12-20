package mem

import (
	"testing"

	"github.com/mrmhthegreat/allauth-go/internal/storetest"
)

func TestContract(t *testing.T) { storetest.Run(t, New()) }
