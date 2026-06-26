import re
import struct

import flare_emu

from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.lang import OperandType
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SourceType
from ghidra.util.task import ConsoleTaskMonitor
from pyghidra.script import get_current_interpreter


current_script = get_current_interpreter()
currentProgram = current_script.getCurrentProgram()
BADADDR = -1


def _to_addr(addr):
    if hasattr(addr, "getOffset"):
        return addr
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(addr)


def _is_bad_addr(addr):
    return addr is None or addr == BADADDR


def _operand_type_has(name, operand_type):
    predicate = getattr(OperandType, name, None)
    if predicate is None:
        return False
    return predicate(operand_type)


class EmuBasicBlock(object):
    def __init__(self, flowchart, id, start, size, end, successors, block_type=None):
        self.start_ea = start
        self.size = size
        self.end_ea = end
        self.successors = successors
        self.type = block_type
        self.id = id
        self.flowchart = flowchart

    def succs(self):
        for addr in self.successors:
            bb = self.getBlockByAddr(addr)
            if bb is not None:
                yield bb

    def getBlockByAddr(self, addr):
        for bb in self.flowchart:
            if addr >= bb.start_ea and addr < bb.end_ea:
                return bb
        return None


class GhidraAnalysisHelper(flare_emu.AnalysisHelper):
    def __init__(self, eh):
        super(GhidraAnalysisHelper, self).__init__()
        self.eh = eh
        self.listing = currentProgram.getListing()
        self.memory = currentProgram.getMemory()
        self.function_manager = currentProgram.getFunctionManager()
        self.symbol_table = currentProgram.getSymbolTable()
        self.reference_manager = currentProgram.getReferenceManager()
        self.monitor = ConsoleTaskMonitor()

        lang = currentProgram.getLanguage()
        self.arch = self._normalize_arch(str(lang.getProcessor()).upper())
        self.bitness = lang.getDefaultSpace().getSize()
        self.filetype = self._normalize_filetype(currentProgram.getExecutableFormat())

    def _normalize_arch(self, arch):
        if arch in ["AARCH64", "ARM64"]:
            return "ARM64"
        if arch in ["X86", "X86-64"]:
            return "X86"
        return arch

    def _normalize_filetype(self, filetype):
        if filetype == "Portable Executable (PE)":
            return "PE"
        if filetype in ["Executable and Linking Format (ELF)", "ELF"]:
            return "ELF"
        if filetype in ["Mach-O", "Mac OS X Mach-O"]:
            return "MACHO"
        return "UNKNOWN"

    def _get_instruction(self, addr):
        return self.listing.getInstructionAt(_to_addr(addr))

    def _get_instruction_containing(self, addr):
        return self.listing.getInstructionContaining(_to_addr(addr))

    def _get_memory_block(self, addr):
        if _is_bad_addr(addr):
            return None
        return self.memory.getBlock(_to_addr(addr))

    def _read_int(self, addr, size):
        return struct.unpack("<%s" % {2: "H", 4: "I", 8: "Q"}[size], self.getBytes(addr, size))[0]

    def _block_end(self, addr):
        block = self._get_memory_block(addr)
        if block is None:
            return None
        return block.getEnd().getOffset() + 1

    def _instruction_end(self, inst):
        if inst is None:
            return None
        return inst.getMaxAddress().getOffset() + 1

    def _symbol_name_at(self, addr):
        symbol = self.symbol_table.getPrimarySymbol(_to_addr(addr))
        if symbol is not None:
            return symbol.getName()
        return None

    def getFunc(self, addr):
        if _is_bad_addr(addr):
            return None
        return self.function_manager.getFunctionContaining(_to_addr(addr))

    def getFuncStart(self, addr):
        func = self.getFunc(addr)
        if func is not None:
            return func.getEntryPoint().getOffset()
        return None

    def getFuncEnd(self, addr):
        func = self.getFunc(addr)
        if func is None:
            return None
        inst = self._get_instruction_containing(func.getBody().getMaxAddress())
        end = self._instruction_end(inst)
        if end is not None:
            return end
        return func.getBody().getMaxAddress().getOffset() + 1

    def getFuncName(self, addr, normalized=True):
        func = self.getFunc(addr)
        if func is None:
            return None
        name = func.getName()
        if normalized:
            return self.normalizeFuncName(name)
        return name

    def getMnem(self, addr):
        inst = self._get_instruction(addr)
        if inst is None:
            return ""
        return inst.getMnemonicString()

    def _getBlockByAddr(self, addr, flowchart):
        for bb in flowchart:
            if (addr >= bb.start_ea and addr < bb.end_ea) or addr == bb.start_ea:
                return bb
        return None

    # gets address of last instruction in the basic block containing addr
    def getBlockEndInsnAddr(self, addr, flowchart):
        bb = self._getBlockByAddr(addr, flowchart)
        if bb is None:
            return None
        inst = self.listing.getInstructionBefore(_to_addr(bb.end_ea))
        if inst is None:
            return bb.end_ea - 1
        return inst.getAddress().getOffset()

    def getMinimumAddr(self):
        return self.memory.getMinAddress().getOffset()

    def getMaximumAddr(self):
        return self.memory.getMaxAddress().getOffset()

    def getBytes(self, addr, size):
        return bytes((self.memory.getByte(_to_addr(addr + i)) & 0xff for i in range(size)))

    def getCString(self, addr):
        buf = bytearray()
        while True:
            byte = self.memory.getByte(_to_addr(addr)) & 0xff
            if byte == 0:
                break
            buf.append(byte)
            addr += 1
        return bytes(buf)

    def getOperand(self, addr, opndNum):
        inst = self._get_instruction(addr)
        if inst is None:
            return ""
        operand = inst.getDefaultOperandRepresentation(opndNum)
        if self.getOpndType(addr, opndNum) == self.o_reg and self.arch == "X86":
            return operand.lower()
        return operand

    def getWordValue(self, addr):
        return self._read_int(addr, 2)

    def getDwordValue(self, addr):
        return self._read_int(addr, 4)

    def getQWordValue(self, addr):
        return self._read_int(addr, 8)

    def isThumbMode(self, addr):
        register = currentProgram.getLanguage().getRegister("TMode")
        if register is None:
            return False
        register_value = currentProgram.getProgramContext().getRegisterValue(
            register, _to_addr(addr)
        )
        return register_value is not None and register_value.getUnsignedValue().intValue() == 1

    def getSegmentName(self, addr):
        block = self._get_memory_block(addr)
        return block.getName() if block is not None else None

    def getSegmentStart(self, addr):
        block = self._get_memory_block(addr)
        return block.getStart().getOffset() if block is not None else None

    def getSegmentEnd(self, addr):
        return self._block_end(addr)

    def getSegmentDefinedSize(self, addr):
        block = self._get_memory_block(addr)
        if block is None:
            return None
        if hasattr(block, "isInitialized") and not block.isInitialized():
            return 0
        return block.getSize()

    def getSegments(self):
        return [block.getStart().getOffset() for block in self.memory.getBlocks()]

    def getSegmentSize(self, addr):
        start = self.getSegmentStart(addr)
        end = self.getSegmentEnd(addr)
        if start is None or end is None:
            return None
        return end - start

    def getSectionName(self, addr):
        return self.getSegmentName(addr)

    def getSectionStart(self, addr):
        return self.getSegmentStart(addr)

    def getSectionEnd(self, addr):
        return self.getSegmentEnd(addr)

    def getSectionSize(self, addr):
        return self.getSegmentSize(addr)

    def getSections(self):
        return self.getSegments()

    # gets disassembled instruction with names and comments as a string
    def getDisasmLine(self, addr):
        inst = self._get_instruction(addr)
        if inst is None:
            return ""
        return inst.toString()

    def getName(self, addr):
        if _is_bad_addr(addr):
            return ""
        func = self.function_manager.getFunctionAt(_to_addr(addr))
        if func is not None:
            return func.getName()
        name = self._symbol_name_at(addr)
        return name if name is not None else ""

    def getNameAddr(self, name):
        if name is None:
            return BADADDR

        for symbol in self._get_symbols_by_name(name):
            return symbol.getAddress().getOffset()

        normalized = self.normalizeFuncName(name)
        if normalized != name:
            for symbol in self._get_symbols_by_name(normalized):
                return symbol.getAddress().getOffset()

        return BADADDR

    def _get_symbols_by_name(self, name):
        for method_name in ["getLabelOrFunctionSymbols", "getGlobalSymbols", "getSymbols"]:
            method = getattr(self.symbol_table, method_name, None)
            if method is None:
                continue
            try:
                if method_name == "getLabelOrFunctionSymbols":
                    symbols = method(name, None)
                else:
                    symbols = method(name)
                found = False
                for symbol in symbols:
                    if str(symbol.getName()) == name:
                        found = True
                        yield symbol
                if found:
                    return
            except Exception:
                pass

        iterator = getattr(self.symbol_table, "getSymbolIterator", None)
        if iterator is None:
            return
        try:
            symbols = iterator(name, True)
            while symbols.hasNext():
                symbol = symbols.next()
                symbol_name = str(symbol.getName())
                if symbol_name == name:
                    yield symbol
                elif symbol_name > name:
                    break
        except Exception:
            return

    def getOpndType(self, addr, opndNum):
        inst = self._get_instruction(addr)
        if inst is None:
            return None
        operand_type = inst.getOperandType(opndNum)
        if _operand_type_has("isRegister", operand_type):
            return self.o_reg
        if _operand_type_has("isCodeReference", operand_type):
            return self.o_near
        if _operand_type_has("isDataReference", operand_type):
            return self.o_mem
        if _operand_type_has("isAddress", operand_type):
            return self.o_near
        if _operand_type_has("isScalar", operand_type):
            return self.o_imm
        return operand_type

    def getOpndValue(self, addr, opndNum):
        inst = self._get_instruction(addr)
        if inst is None:
            return None

        op_objects = list(inst.getOpObjects(opndNum))
        for obj in op_objects:
            if hasattr(obj, "getAddressSpace") and hasattr(obj, "getOffset"):
                return obj.getOffset()
        for obj in op_objects:
            if hasattr(obj, "getValue") and not hasattr(obj, "getName"):
                return obj.getValue()
        return None

    def makeInsn(self, addr):
        current_script.disassemble(_to_addr(addr))

    def createFunction(self, addr):
        cmd = CreateFunctionCmd(_to_addr(addr))
        cmd.applyTo(currentProgram, self.monitor)

    def getFlowChart(self, addr):
        func = self.getFunc(addr)
        if func is None:
            return []

        model = BasicBlockModel(currentProgram)
        blocks_info = []
        blocks = model.getCodeBlocksContaining(func.getBody(), self.monitor)
        while blocks.hasNext():
            bb = blocks.next()
            start = bb.getFirstStartAddress().getOffset()
            end = bb.getMaxAddress().getOffset() + 1
            destinations = bb.getDestinations(self.monitor)
            successors = []
            while destinations.hasNext():
                dest = destinations.next()
                successors.append(dest.getDestinationAddress().getOffset())
            blocks_info.append((start, end, successors, bb.getFlowType()))

        func_start = func.getEntryPoint().getOffset()
        blocks_info.sort(key=lambda info: (info[0] != func_start, info[0]))

        flowchart = []
        for block_id, (start, end, successors, flow_type) in enumerate(blocks_info):
            flowchart.append(EmuBasicBlock(
                flowchart,
                block_id,
                start,
                end - start,
                end,
                successors,
                flow_type
            ))
        return flowchart

    def getSpDelta(self, addr):
        return 0

    def getXrefsTo(self, addr):
        return [ref.getFromAddress().getOffset()
                for ref in self.reference_manager.getReferencesTo(_to_addr(addr))]

    def getArch(self):
        return self.arch

    def getBitness(self):
        return self.bitness

    def getFileType(self):
        return self.filetype

    def getInsnSize(self, addr):
        inst = self._get_instruction(addr)
        if inst is None:
            return 0
        return inst.getLength()

    def isTerminatingBB(self, bb):
        flow_type = bb.type
        if flow_type is not None and flow_type.isTerminal():
            return True
        return len(list(bb.succs())) == 0

    def skipJumpTable(self, addr):
        inst = self.listing.getInstructionAt(_to_addr(addr))
        if inst is None:
            inst = self.listing.getInstructionAfter(_to_addr(addr))
        return inst.getAddress().getOffset() if inst is not None else addr

    def setName(self, addr, name, size=0):
        self.symbol_table.createLabel(_to_addr(addr), name, SourceType.USER_DEFINED)

    def setComment(self, addr, comment, repeatable=False):
        comment_type = CodeUnit.REPEATABLE_COMMENT if repeatable else CodeUnit.EOL_COMMENT
        code_unit = self.listing.getCodeUnitAt(_to_addr(addr))
        if code_unit is not None:
            code_unit.setComment(comment_type, comment)

    def normalizeFuncName(self, funcName):
        if funcName is None:
            return None
        # remove appended _n from IDA Pro names
        if funcName.startswith("sub_") or funcName.startswith("loc_"):
            return funcName
        funcName = re.sub(r"_[\d]+$", "", funcName)
        return funcName
