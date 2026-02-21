package blockain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/btcsuite/btcutil/base58"
	"golang.org/x/crypto/ripemd160"
)

const (
	MINING_DIFFICULTY = 3
	MINING_SENDER     = "THE BLOCKCHAIN"
	MINING_REWARD     = 1.0
)

// ===================交易========================
type Transaction struct {
	senderPulicKey             *ecdsa.PublicKey
	senderBlockchainAddress    string
	recipientBlockchainAddress string
	value                      float32
	Signature                  *Signature
}

func (t *Transaction) tprint() {
	fmt.Println("---------------")
	fmt.Printf("senderPulicKey  %s\n", t.senderPulicKey.Y.Text(16))
	fmt.Printf("senderBlockchainAddress      %s\n", t.senderBlockchainAddress)
	fmt.Printf("recipientBlockchainAddress      %s\n", t.recipientBlockchainAddress)
	fmt.Printf("value      %0.2f\n", t.value)
}
func NewTransaction(senderPubKey *ecdsa.PublicKey, senderAddr string, recipientAddr string, value float32) *Transaction {
	return &Transaction{
		senderPulicKey:             senderPubKey,
		senderBlockchainAddress:    senderAddr,
		recipientBlockchainAddress: recipientAddr,
		value:                      value,
	}
}
func (t *Transaction) Sign(privateKey *ecdsa.PrivateKey) *Signature {
	m, _ := json.Marshal(t)
	//data := fmt.Sprintf("{\"sender\":\"%s\",\"recipient\":\"%s\",\"value\":%f} ", t.senderBlockchainAddress, t.recipientBlockchainAddress, t.value)
	fmt.Println(string(m))
	hash := sha256.Sum256([]byte(m))
	r, s, _ := ecdsa.Sign(rand.Reader, privateKey, hash[:])
	return &Signature{r, s}
}

func (t *Transaction) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Sender    string  `json:"sender"`
		Recipient string  `json:"recipient"`
		Value     float32 `json:"value"`
	}{
		Sender:    t.senderBlockchainAddress,
		Recipient: t.recipientBlockchainAddress,
		Value:     t.value,
	})
}

// ==================区块======================
type Block struct {
	nonce        int
	previousHash [32]byte
	timestmap    int64
	transactions []*Transaction
}

func NewBlock(nonce int, previousHash [32]byte, transactions []*Transaction) *Block {
	return &Block{
		nonce:        nonce,
		previousHash: previousHash,
		timestmap:    time.Now().UnixNano(),
		transactions: transactions,
	}
}
func (b *Block) Hash() [32]byte {
	m, _ := json.Marshal(b)
	return sha256.Sum256([]byte(m))

}
func (b *Block) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		PreviousHash [32]byte       `json:"previousHash"`
		Nonce        int            `json:"nonce"`
		Timestmap    int64          `json:"timestmap"`
		Transactions []*Transaction `json:"transaction"`
	}{
		PreviousHash: b.previousHash,
		Nonce:        b.nonce,
		Timestmap:    b.timestmap,
		Transactions: b.transactions,
	})
}
func (b *Block) bprint() {
	fmt.Printf("timestmap      %d\n", b.timestmap)
	fmt.Printf("nonce          %d\n", b.nonce)
	fmt.Printf("previous_hash  %x\n", b.previousHash)
	for _, t := range b.transactions {
		t.tprint()
	}
}

// ================区块链===================
type Blockchain struct {
	transactionPool   []*Transaction
	chain             []*Block
	blockchainAddress string
	port              uint16
}

func NewBlockchain(blockchainAddress string, port uint16) *Blockchain {
	b := &Block{}
	bc := new(Blockchain)
	bc.blockchainAddress = blockchainAddress
	bc.CreateBlock(0, b.Hash())
	bc.port = port
	return bc
}
func (bc *Blockchain) CreateBlock(nonce int, previousHash [32]byte) *Block {
	b := NewBlock(nonce, previousHash, bc.transactionPool)
	bc.chain = append(bc.chain, b)
	bc.transactionPool = []*Transaction{}
	return b
}
func (bc *Blockchain) LastBlock() *Block {
	return bc.chain[len(bc.chain)-1]

}
func (bc *Blockchain) AddTransaction(t *Transaction, senderPublicKey *ecdsa.PublicKey, s *Signature) bool {
	if bc.VerifyTransactionSignature(senderPublicKey, s, t) {
		bc.transactionPool = append(bc.transactionPool, t)
		return true
	} else {
		fmt.Println("ERROE: Verify Transaction")
	}
	return false
}

func (bc *Blockchain) CopyTransactionPool() []*Transaction {
	transaction := make([]*Transaction, 0)
	for _, t := range bc.transactionPool {
		transaction = append(transaction, NewTransaction(t.senderPulicKey, t.senderBlockchainAddress, t.recipientBlockchainAddress, t.value))
	}
	return transaction
}
func (bc *Blockchain) ValidProof(nonce int, previousHash [32]byte, transactions []*Transaction, difficulty int) bool {
	zero := strings.Repeat("0", MINING_DIFFICULTY)
	guessBlock := Block{timestmap: 0, nonce: nonce, previousHash: previousHash, transactions: transactions}
	guessHashStr := fmt.Sprintf("%x", guessBlock.Hash())

	return guessHashStr[:difficulty] == zero
}

func (bc *Blockchain) Proof0Work() int {
	transactions := bc.CopyTransactionPool()
	previousHash := bc.LastBlock().Hash()
	nonce := 0
	for !bc.ValidProof(nonce, previousHash, transactions, MINING_DIFFICULTY) {
		nonce += 1
	}
	return nonce
}

func (bc *Blockchain) Mining(wallet *Wallet) bool {
	mini_tra := NewTransaction(SystemPublicKey, MINING_SENDER, wallet.BlockchainAddress(), MINING_REWARD)
	bc.transactionPool = append(bc.transactionPool, mini_tra)
	nonce := bc.Proof0Work()
	previousHash := bc.LastBlock().Hash()
	bc.CreateBlock(nonce, previousHash)
	fmt.Println("action=mining, status=success")
	return true
}
func (bc *Blockchain) CalculateTotalAmount(blockchainAddress string) float32 {
	var totalAmount float32 = 0.0
	for _, b := range bc.chain {
		for _, t := range b.transactions {
			if blockchainAddress == t.recipientBlockchainAddress {
				totalAmount += t.value
			}
			if blockchainAddress == t.senderBlockchainAddress {
				totalAmount -= t.value
			}
		}
	}
	return totalAmount
}
func (bc *Blockchain) VerifyTransactionSignature(senderPublicKey *ecdsa.PublicKey, s *Signature, t *Transaction) bool {
	fmt.Println("Verify:")
	m, _ := json.Marshal(t)
	fmt.Println(string(m))
	h := sha256.Sum256([]byte(m))
	return ecdsa.Verify(senderPublicKey, h[:], s.R, s.S)
}
func (bc *Blockchain) Bcprint() {
	for i, block := range bc.chain {
		fmt.Printf("%s Chain %d %s\n", "===", i, "===")
		block.bprint()
	}
}

// =============钱包==============
type Wallet struct {
	privateKey        *ecdsa.PrivateKey
	publicKey         *ecdsa.PublicKey
	blockchainAddress string
}

func NewWallet() *Wallet {
	w := new(Wallet)
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.privateKey = privateKey
	w.publicKey = &w.privateKey.PublicKey

	h2 := sha256.New()
	h2.Write(w.publicKey.X.Bytes())
	h2.Write(w.publicKey.Y.Bytes())
	digest2 := h2.Sum(nil)
	h3 := ripemd160.New()
	h3.Write(digest2)
	digest3 := h3.Sum(nil)
	vd4 := make([]byte, 21)
	vd4[0] = 0x00
	copy(vd4, digest3[:])
	h5 := sha256.New()
	h5.Write(vd4)
	digest5 := h5.Sum(nil)
	h6 := sha256.New()
	h6.Write(digest5)
	digest6 := h6.Sum(nil)
	chsum := digest6[:4]
	dc8 := make([]byte, 25)
	copy(dc8[:21], vd4[:])
	copy(dc8[:], chsum[:])
	address := base58.Encode(dc8)
	w.blockchainAddress = address
	return w
}
func (w *Wallet) PrivateKey() *ecdsa.PrivateKey {
	return w.privateKey
}
func (w *Wallet) PrivateKeyStr() string {
	return fmt.Sprintf("%x", w.privateKey.D.Bytes())
}
func (w *Wallet) PublicKey() *ecdsa.PublicKey {
	return w.publicKey
}
func (w *Wallet) PublicKeyStr() string {
	return fmt.Sprintf("%X%X", w.publicKey.X.Bytes(), w.publicKey.Y.Bytes())
}
func (w *Wallet) BlockchainAddress() string {
	return w.blockchainAddress
}

var SystemPublicKey *ecdsa.PublicKey

func init() {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	SystemPublicKey = &privateKey.PublicKey
}

// =================签名===============
type Signature struct {
	R *big.Int
	S *big.Int
}

func (s *Signature) String() string {
	return fmt.Sprintf("%x%x", s.R, s.S)
}
