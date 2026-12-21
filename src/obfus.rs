use std::io::{Read as _, Write as _};

const HEADER_MAGIC: [u8; 4] = [0x7f, 0x45, 0x4c, 0x46];

#[repr(C, packed)]
#[derive(Debug)]
pub struct ElfHeader {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

pub struct Obfuscator {
    input: memmap2::Mmap,
    pub output: memmap2::MmapMut,
    elf_hdr: ElfHeader,
    sec_hdr: String,
    sec_table: u64,
    dyn_strings: String,
    string_table: String,
}

impl Obfuscator {
    pub fn open(input_path: &str, output_path: &str) -> crate::error::Result<Obfuscator> {
        let file = match std::fs::OpenOptions::new().read(true).open(input_path) {
            Ok(file) => file,
            Err(e) => {
                return Err(crate::error::Error::OpenFile(e));
            }
        };

        let input = unsafe { memmap2::Mmap::map(&file).map_err(crate::error::Error::Mmap)? };
        if !Self::is_elf(&input) {
            return Err(crate::error::Error::InvalidMagic);
        }

        let mut output_file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(output_path)
        {
            Ok(file) => file,
            Err(e) => {
                return Err(crate::error::Error::CreateFile(e));
            }
        };

        let mut input_contents = Vec::new();
        file.try_clone()
            .map_err(crate::error::Error::Io)?
            .take(usize::MAX as u64)
            .read_to_end(&mut input_contents)
            .map_err(crate::error::Error::Io)?;
        output_file
            .write_all(&input_contents)
            .map_err(crate::error::Error::Io)?;

        let output =
            unsafe { memmap2::MmapMut::map_mut(&output_file).map_err(crate::error::Error::Mmap)? };

        let elf_hdr: ElfHeader = unsafe { std::ptr::read(input.as_ptr() as *const ElfHeader) };

        let sec_table = match input[4] == 2 {
            true => u64::from_le_bytes(input[40..48].try_into().unwrap()),
            false => u32::from_le_bytes(input[32..36].try_into().unwrap()) as u64,
        };

        let sh_table_header_addr = (u16::from_le_bytes(input[62..64].try_into().unwrap()) as u64
            * (elf_hdr.e_shentsize as u64)
            + sec_table) as usize;

        let sh_table_header =
            &input[sh_table_header_addr..sh_table_header_addr + elf_hdr.e_shentsize as usize];

        let sh_table_addr =
            u64::from_le_bytes(sh_table_header[24..32].try_into().unwrap()) as usize;

        let mut curr_strings = -1;
        let mut index = sh_table_addr;
        let mut curr_byte;

        while curr_strings < elf_hdr.e_shnum as isize {
            curr_byte = input[index] as isize;
            if curr_byte == 0 {
                curr_strings += 1;
            }
            index += 1;
        }

        let mut data_copy: Vec<u8> = vec![0; index - sh_table_addr];
        data_copy.copy_from_slice(&input[sh_table_addr..index]);

        for byte in &mut data_copy {
            if *byte == 0 {
                *byte = b' ';
            }
        }

        let sec_hdr = String::from_utf8_lossy(&data_copy).to_string();

        let mut obfus = Obfuscator {
            input,
            output,
            sec_hdr,
            elf_hdr,
            sec_table,
            dyn_strings: String::new(),
            string_table: String::new(),
        };

        let (section_addr, section_size, _, _) = obfus.get_section(".dynstr").unwrap();
        obfus.dyn_strings =
            String::from_utf8_lossy(&obfus.input[section_addr..section_addr + section_size])
                .to_string();

        let (section_addr, section_size, _, _) =
            obfus.get_section(".strtab").unwrap_or((0, 0, 0, 0));
        if section_addr != 0 && section_size != 0 {
            obfus.string_table =
                String::from_utf8_lossy(&obfus.input[section_addr..section_addr + section_size])
                    .to_string();
        }

        Ok(obfus)
    }

    fn is_elf(mmap: &memmap2::Mmap) -> bool {
        mmap[0..4] == HEADER_MAGIC
    }

    fn is_64bit(&self) -> bool {
        self.input[4] == 2
    }

    fn is_enable_pie(&self) -> bool {
        self.input[16] != 2
    }

    fn is_stripped(&self) -> bool {
        self.get_section(".symtab").is_err()
    }

    fn v2p(&self, virtual_addr: usize, section: &str) -> usize {
        let (section_addr, _, _, vaddr) = self.get_section(section).unwrap();

        section_addr + virtual_addr - vaddr
    }

    /// Translate a virtual address to a file offset using the PT_LOAD program
    /// headers (what the kernel/loader actually maps), so it stays correct even
    /// when section headers are later stripped or falsified.
    fn vaddr_to_offset(&self, vaddr: u64) -> Option<usize> {
        const PT_LOAD: u32 = 1;
        let ph_off = self.elf_hdr.e_phoff as usize;
        let ph_num = self.elf_hdr.e_phnum as usize;
        let ph_ent = self.elf_hdr.e_phentsize as usize;

        for i in 0..ph_num {
            let base = ph_off + i * ph_ent;
            if ph_ent == 0 || base + ph_ent > self.input.len() {
                break;
            }
            let ph = &self.input[base..base + ph_ent];

            if self.is_64bit() {
                if u32::from_le_bytes(ph[0..4].try_into().unwrap()) != PT_LOAD {
                    continue;
                }
                let p_offset = u64::from_le_bytes(ph[8..16].try_into().unwrap());
                let p_vaddr = u64::from_le_bytes(ph[16..24].try_into().unwrap());
                let p_filesz = u64::from_le_bytes(ph[32..40].try_into().unwrap());
                if vaddr >= p_vaddr && vaddr < p_vaddr + p_filesz {
                    return Some((p_offset + (vaddr - p_vaddr)) as usize);
                }
            } else {
                if u32::from_le_bytes(ph[0..4].try_into().unwrap()) != PT_LOAD {
                    continue;
                }
                let p_offset = u32::from_le_bytes(ph[4..8].try_into().unwrap()) as u64;
                let p_vaddr = u32::from_le_bytes(ph[8..12].try_into().unwrap()) as u64;
                let p_filesz = u32::from_le_bytes(ph[16..20].try_into().unwrap()) as u64;
                if vaddr >= p_vaddr && vaddr < p_vaddr + p_filesz {
                    return Some((p_offset + (vaddr - p_vaddr)) as usize);
                }
            }
        }

        None
    }

    // (section_addr, section_size, entry_size, vaddr)
    fn get_section(&self, section: &str) -> crate::error::Result<(usize, usize, usize, usize)> {
        let searched_idx = self.sec_hdr.find(section).unwrap_or(usize::MAX);
        if searched_idx == usize::MAX {
            return Err(crate::error::Error::InvalidOption("section not found"));
        }

        for i in 0..self.elf_hdr.e_shnum as u64 {
            let sec_hdr =
                self.input[(self.sec_table + i * self.elf_hdr.e_shentsize as u64) as usize
                    ..(self.sec_table + (i + 1) * self.elf_hdr.e_shentsize as u64) as usize]
                    .to_vec();
            let string_offset = u32::from_le_bytes(sec_hdr[0..4].try_into().unwrap());
            if string_offset == searched_idx as u32 {
                if self.is_64bit() {
                    return Ok((
                        u64::from_le_bytes(sec_hdr[24..32].try_into().unwrap()) as usize,
                        u64::from_le_bytes(sec_hdr[32..40].try_into().unwrap()) as usize,
                        u64::from_le_bytes(sec_hdr[56..64].try_into().unwrap()) as usize,
                        u64::from_le_bytes(sec_hdr[16..24].try_into().unwrap()) as usize,
                    ));
                } else {
                    return Ok((
                        u32::from_le_bytes(sec_hdr[16..20].try_into().unwrap()) as usize,
                        u32::from_le_bytes(sec_hdr[20..24].try_into().unwrap()) as usize,
                        u32::from_le_bytes(sec_hdr[36..40].try_into().unwrap()) as usize,
                        u32::from_le_bytes(sec_hdr[12..16].try_into().unwrap()) as usize,
                    ));
                }
            }
        }

        Err(crate::error::Error::NotFound(
            "section not found".to_owned() + section,
        ))
    }

    pub fn change_class(&mut self) -> crate::error::Result<()> {
        self.output[4] = 3 - self.output[4];

        Ok(())
    }

    pub fn change_endian(&mut self) -> crate::error::Result<()> {
        self.output[5] = 3 - self.output[5];

        Ok(())
    }

    pub fn nullify_sec_hdr(&mut self) -> crate::error::Result<()> {
        for i in 0..self.elf_hdr.e_shnum as u64 {
            let offset = self.elf_hdr.e_shoff + i * self.elf_hdr.e_shentsize as u64;
            self.output[offset as usize..(offset + self.elf_hdr.e_shentsize as u64) as usize]
                .fill(0);
        }

        Ok(())
    }

    pub fn nullify_section(&mut self, section: &str) -> crate::error::Result<()> {
        let (section_addr, section_size, _, _) = self.get_section(section)?;
        self.output[section_addr..section_addr + section_size].fill(0);

        Ok(())
    }

    fn get_dyn_func_idx(&self, function: &str) -> crate::error::Result<u64> {
        let idx = self.dyn_strings.find(function).unwrap();
        let (section_addr, section_size, entry_size, _) = self.get_section(".dynsym").unwrap();

        let dynsym_section = &self.input[section_addr..section_addr + section_size];

        for i in 0..section_size / entry_size {
            let entry = &dynsym_section[i * entry_size..(i + 1) * entry_size];
            let name_offset = u32::from_le_bytes(entry[0..4].try_into().unwrap());
            if name_offset == idx as u32 {
                return Ok(i as u64);
            }
        }

        Err(crate::error::Error::NotFound(
            "function not found".to_owned() + function,
        ))
    }

    fn get_func_addr_by_name(&self, function: &str) -> crate::error::Result<u64> {
        let idx = self.string_table.find(function).unwrap();
        let (section_addr, section_size, entry_size, _) = self.get_section(".symtab").unwrap();

        let dynsym_section = &self.input[section_addr..section_addr + section_size];

        for i in 0..section_size / entry_size {
            let entry = &dynsym_section[i * entry_size..(i + 1) * entry_size];
            if self.is_64bit() {
                if u32::from_le_bytes(entry[0..4].try_into().unwrap()) == idx as u32 {
                    return Ok(u64::from_le_bytes(entry[8..16].try_into().unwrap()));
                }
            } else if u32::from_le_bytes(entry[0..4].try_into().unwrap()) == idx as u32 {
                return Ok(u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64);
            }
        }

        Err(crate::error::Error::NotFound(
            "function not found".to_owned() + function,
        ))
    }

    pub fn got_overwrite(
        &mut self,
        target_function_name: &str,
        new_func_name: &str,
    ) -> crate::error::Result<()> {
        if self.is_enable_pie() {
            return Err(crate::error::Error::InvalidOption(
                "replacing GOT get will no effect with PIE enabled",
            ));
        } else if self.is_stripped() {
            return Err(crate::error::Error::InvalidOption(
                "cannot overwrite GOT with stripped binary",
            ));
        }

        let dyn_func = self.get_dyn_func_idx(target_function_name)?;

        if self.is_64bit() {
            let (section_addr, section_size, entry_size, _) =
                self.get_section(".rela.plt").unwrap();

            for i in 0..section_size / entry_size {
                let entry = &self.input[section_addr..section_addr + section_size]
                    [i * entry_size..(i + 1) * entry_size];

                if u64::from_le_bytes(entry[8..16].try_into().unwrap()) >> 32 == dyn_func {
                    let offset = u64::from_le_bytes(entry[0..8].try_into().unwrap());
                    let addr = self.v2p(offset as usize, ".got.plt");
                    let new_func_addr = self.get_func_addr_by_name(new_func_name);
                    self.output[addr..addr + 8]
                        .copy_from_slice(&new_func_addr.unwrap().to_le_bytes());

                    return Ok(());
                }
            }
        } else {
            let (section_addr, section_size, entry_size, _) = self.get_section(".rel.plt").unwrap();
            for i in 0..section_size / entry_size {
                let entry = &self.input[section_addr..section_addr + section_size]
                    [i * entry_size..(i + 1) * entry_size];

                if (u32::from_le_bytes(entry[8..16].try_into().unwrap()) >> 8) as u64 == dyn_func {
                    let offset = u32::from_le_bytes(entry[0..4].try_into().unwrap());
                    let addr = self.v2p(offset as usize, ".got.plt");
                    let new_func_addr = self.get_func_addr_by_name(new_func_name);
                    self.output[addr..addr + 4]
                        .copy_from_slice(&new_func_addr.unwrap().to_le_bytes());

                    return Ok(());
                }
            }
        }

        Err(crate::error::Error::Obfuscation("failed to overwrite GOT"))
    }

    /// Relocation-driven hiding ("turn the loader into the decoder").
    ///
    /// The real pointer values that the dynamic loader writes at load time are
    /// kept only in the relocation entries (the RELA `r_addend`, or the symbol a
    /// GLOB_DAT resolves to). Here we blank out the *target* bytes in the on-disk
    /// image. Because RELA relocations carry an explicit addend, the loader never
    /// reads those target bytes; it recomputes and writes them before the program
    /// runs, so behaviour is identical. Statically, however, init_array /
    /// fini_array entries, relocated data pointers and GOT data slots now read as
    /// zero: a disassembler that does not emulate relocations cannot follow them.
    ///
    /// Only safe relocation types are touched:
    ///   * `R_X86_64_RELATIVE`  — on-disk bytes hold the real pointer (best target)
    ///   * `R_X86_64_GLOB_DAT`  — resolved eagerly at startup
    ///   * `R_X86_64_64`        — absolute, resolved eagerly at startup
    /// `R_X86_64_JUMP_SLOT` (lazy PLT, where the on-disk bytes are the live PLT
    /// stub until first call) and `R_X86_64_IRELATIVE` are deliberately skipped.
    ///
    /// Returns the number of pointers blanked.
    pub fn hide_relocations(&mut self) -> crate::error::Result<usize> {
        if !self.is_64bit() {
            return Err(crate::error::Error::InvalidOption(
                "relocation hiding supports only 64-bit (RELA) binaries",
            ));
        }

        const R_X86_64_64: u32 = 1;
        const R_X86_64_GLOB_DAT: u32 = 6;
        const R_X86_64_RELATIVE: u32 = 8;

        let mut hidden = 0usize;

        for sec in [".rela.dyn", ".rela.plt"] {
            let (section_addr, section_size, entry_size, _) = match self.get_section(sec) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if entry_size == 0 {
                continue;
            }

            for i in 0..section_size / entry_size {
                let start = section_addr + i * entry_size;
                let r_offset = u64::from_le_bytes(self.input[start..start + 8].try_into().unwrap());
                // r_info is 8 bytes; the type is its low 32 bits (first dword in LE).
                let r_type =
                    u32::from_le_bytes(self.input[start + 8..start + 12].try_into().unwrap());

                if r_type != R_X86_64_RELATIVE
                    && r_type != R_X86_64_GLOB_DAT
                    && r_type != R_X86_64_64
                {
                    continue;
                }

                if let Some(off) = self.vaddr_to_offset(r_offset) {
                    if off + 8 <= self.output.len() {
                        self.output[off..off + 8].fill(0);
                        hidden += 1;
                    }
                }
            }
        }

        Ok(hidden)
    }

    pub fn swap_symbol_names(&mut self, func_a: &str, func_b: &str) -> crate::error::Result<()> {
        if self.is_stripped() {
            return Err(crate::error::Error::InvalidOption(
                "cannot swap symbol names with stripped binary",
            ));
        }

        if func_a == func_b {
            return Err(crate::error::Error::InvalidOption(
                "two distinct symbol names are required",
            ));
        }

        let idx_a = self.string_table.find(func_a).ok_or_else(|| {
            crate::error::Error::NotFound("symbol not found: ".to_owned() + func_a)
        })?;
        let idx_b = self.string_table.find(func_b).ok_or_else(|| {
            crate::error::Error::NotFound("symbol not found: ".to_owned() + func_b)
        })?;

        let (section_addr, section_size, entry_size, _) = self.get_section(".symtab")?;
        let symtab = &self.input[section_addr..section_addr + section_size];

        let mut entry_a: Option<usize> = None;
        let mut entry_b: Option<usize> = None;

        for i in 0..section_size / entry_size {
            let entry = &symtab[i * entry_size..(i + 1) * entry_size];
            let name_offset = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
            if name_offset == idx_a {
                entry_a = Some(i);
            } else if name_offset == idx_b {
                entry_b = Some(i);
            }
        }

        let entry_a = entry_a.ok_or_else(|| {
            crate::error::Error::NotFound("symtab entry not found: ".to_owned() + func_a)
        })?;
        let entry_b = entry_b.ok_or_else(|| {
            crate::error::Error::NotFound("symtab entry not found: ".to_owned() + func_b)
        })?;

        let off_a = section_addr + entry_a * entry_size;
        let off_b = section_addr + entry_b * entry_size;

        // st_name is the first 4 bytes of an Elf{32,64}_Sym entry on both classes.
        let name_a_bytes = (idx_a as u32).to_le_bytes();
        let name_b_bytes = (idx_b as u32).to_le_bytes();

        self.output[off_a..off_a + 4].copy_from_slice(&name_b_bytes);
        self.output[off_b..off_b + 4].copy_from_slice(&name_a_bytes);
        self.apply_dwarf_swap(func_a, func_b)?;

        Ok(())
    }

    fn apply_dwarf_swap(&mut self, func_a: &str, func_b: &str) -> crate::error::Result<()> {
        let lookup_section = |name: &str| -> (usize, &[u8]) {
            match self.get_section(name) {
                Ok((addr, size, _, _)) if size > 0 => (addr, &self.input[addr..addr + size]),
                _ => (0, &[]),
            }
        };

        if lookup_section(".debug_info").1.is_empty() {
            return Ok(());
        }

        let section_map = crate::dwarf::SectionMap {
            get: |id: gimli::SectionId| -> (usize, &[u8]) { lookup_section(id.name()) },
        };

        let edits = crate::dwarf::plan_subprogram_swap(&section_map, func_a, func_b)
            .map_err(|_| crate::error::Error::Obfuscation("failed to parse DWARF"))?;

        for edit in edits {
            let end = edit.offset + edit.bytes.len();
            if end <= self.output.len() {
                self.output[edit.offset..end].copy_from_slice(&edit.bytes);
            }
        }

        Ok(())
    }

    pub fn encrypt_function_name(&mut self, function: &str, key: &str) -> crate::error::Result<()> {
        use sha2::digest::Digest as _;

        let hash = sha2::Sha256::digest(key.as_bytes());
        let encryptor = crypto::aessafe::AesSafe256Encryptor::new(&hash);

        let tmp_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open("/tmp/".to_owned() + function)
            .map_err(crate::error::Error::CreateFile)?;
        aesstream::AesWriter::new(tmp_file, encryptor)
            .map_err(crate::error::Error::OpenFile)?
            .write_all(function.as_bytes())
            .map_err(crate::error::Error::Io)?;

        let mut encrypted_function_name = Vec::new();
        std::fs::File::open("/tmp/".to_owned() + function)
            .map_err(crate::error::Error::OpenFile)?
            .read_to_end(&mut encrypted_function_name)
            .map_err(crate::error::Error::Io)?;

        let idx = self.string_table.find(function).unwrap();
        let (section_addr, _, _, _) = self.get_section(".strtab").unwrap();

        if function.len() > encrypted_function_name.len() {
            let mut tmp = vec![0; function.len() - encrypted_function_name.len()];
            encrypted_function_name.append(&mut tmp);
        } else {
            encrypted_function_name = encrypted_function_name[0..function.len()].to_vec();
        }

        self.output[section_addr + idx..section_addr + idx + function.len()]
            .copy_from_slice(&encrypted_function_name);

        std::fs::remove_file("/tmp/".to_owned() + function)
            .map_err(crate::error::Error::RemoveFile)?;

        Ok(())
    }
}
