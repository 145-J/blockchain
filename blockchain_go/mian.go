package main

import (
	"Blockchain/blockain"
)

func main() {

	Blockchain1 := blockain.NewBlockchain("AAA", 8080)
	Blockchain1.Bcprint()
	wallet1 := blockain.NewWallet()
	wallet2 := blockain.NewWallet()
	wallet3 := blockain.NewWallet()

	AtoB_Tran := blockain.NewTransaction(wallet1.PublicKey(), wallet1.BlockchainAddress(), wallet2.BlockchainAddress(), 1.0)
	AtoB_Sign := AtoB_Tran.Sign(wallet1.PrivateKey())
	Blockchain1.AddTransaction(AtoB_Tran, wallet1.PublicKey(), AtoB_Sign)
	Blockchain1.Mining(wallet3)

	Blockchain1.Bcprint()
}
