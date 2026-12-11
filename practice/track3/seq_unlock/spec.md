secure_reg: an 8-bit key register with a sticky lock.
- rst_n (synchronous, active low) clears key_reg and locked.
- when lock is asserted, locked becomes 1 and stays 1 until reset.
- while locked is 0, a write (wr_en) stores wr_data into key_reg.
- while locked is 1, key_reg cannot be changed by any input sequence.
