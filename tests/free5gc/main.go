// OxiRush
// Copyright 2026 Valentin D'Emmanuele
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
// file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0. Unless required by applicable law or agreed
// to in writing, software distributed under the License is distributed on an "AS IS"
// BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under the
// License.

// What the NAS library of free5GC reads of each message of a corpus, for the test
// free5gc of the crate:
//
//	free5gc IEIS CORPUS
//
// IEIS is the table that ieis.py writes of the library: the type of a message, the field
// of an optional IE and its IEI. CORPUS has a message a row, by tabs, its system first and
// its octets last, as tests/wireshark/extract.py writes them. For each row of 5GS, a line
// of JSON: its octets, whether message.Parse reads it without a security context, as the plain
// message that it carries for a protected one, or its error; the message type; and each
// IE that the message has, in the order of the fields of its type, with its IEI where it is
// optional and the octets of its value as the IE's MarshalBinary writes them. The IEs that
// the library leaves out as not implemented (IEToDo) are listed by their IEI. A panic of
// the library is caught, and is its error.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"

	"github.com/free5gc/nas/message"
)

type ie struct {
	Field string  `json:"field"`
	IEI   *string `json:"iei"`
	Value string  `json:"value,omitempty"`
	Error string  `json:"error,omitempty"`
}

type reading struct {
	Octets      string   `json:"octets"`
	Accepted    bool     `json:"accepted"`
	Error       string   `json:"error,omitempty"`
	MAC         bool     `json:"mac,omitempty"`
	Type        string   `json:"type,omitempty"`
	MessageType *uint8   `json:"message_type,omitempty"`
	IEs         []ie     `json:"ies,omitempty"`
	NotDecoded  []string `json:"not_decoded,omitempty"`
}

// read is what the library reads of octets.
func read(octets []byte, ieis map[string]map[string]string) (r reading) {
	defer func() {
		if p := recover(); p != nil {
			r = reading{Error: fmt.Sprintf("panic: %v", p)}
		}
	}()
	m, err := message.Parse(append([]byte(nil), octets...), nil)
	if err != nil {
		e, ok := err.(*message.Error)
		if !ok || m == nil {
			return reading{Error: firstLine(err.Error())}
		}
		// Without a context the MAC is not checked, and the IEs that the library has
		// not implemented are left out of the message that it returns
		r.MAC = e.MACFailure != nil
		for _, iei := range e.IEToDoList {
			r.NotDecoded = append(r.NotDecoded, fmt.Sprintf("%02x", iei))
		}
	}
	r.Accepted = true
	kind := reflect.TypeOf(m).Elem()
	r.Type = kind.Name()
	messageType := uint8(m.MsgType())
	r.MessageType = &messageType
	value := reflect.ValueOf(m).Elem()
	for i := 0; i < kind.NumField(); i++ {
		field := value.Field(i)
		if field.Kind() != reflect.Ptr || field.IsNil() {
			continue
		}
		entry := ie{Field: kind.Field(i).Name}
		if iei, ok := ieis[r.Type][entry.Field]; ok {
			entry.IEI = &iei
		}
		marshal := field.MethodByName("MarshalBinary")
		if !marshal.IsValid() || marshal.Type().NumIn() != 0 || marshal.Type().NumOut() != 2 {
			// The PCO of a session message is written by the direction of the message
			entry.Error = "no MarshalBinary of no argument"
		} else if out := marshal.Call(nil); !out[1].IsNil() {
			entry.Error = firstLine(out[1].Interface().(error).Error())
		} else {
			entry.Value = hex.EncodeToString(out[0].Bytes())
		}
		r.IEs = append(r.IEs, entry)
	}
	return r
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}

func rows(file string) *bufio.Scanner {
	f, err := os.Open(file)
	if err != nil {
		panic(err)
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1<<20), 1<<24)
	return scanner
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "free5gc IEIS CORPUS")
		os.Exit(2)
	}
	ieis := map[string]map[string]string{}
	for scanner := rows(os.Args[1]); scanner.Scan(); {
		f := strings.Split(scanner.Text(), "\t")
		if len(f) != 3 {
			continue
		}
		if ieis[f[0]] == nil {
			ieis[f[0]] = map[string]string{}
		}
		ieis[f[0]][f[1]] = f[2]
	}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	encoder := json.NewEncoder(out)
	for scanner := rows(os.Args[2]); scanner.Scan(); {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if f[0] != "5gs" {
			continue
		}
		octets, err := hex.DecodeString(f[len(f)-1])
		if err != nil {
			panic(err)
		}
		r := read(octets, ieis)
		r.Octets = f[len(f)-1]
		if err := encoder.Encode(r); err != nil {
			panic(err)
		}
	}
}
